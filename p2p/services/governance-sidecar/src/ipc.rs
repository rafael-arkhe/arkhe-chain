use crate::constitutional::ConstitutionalUpdatePackage;
use crate::gate::{MetacognitiveProfile, VerificationOutcome};
use crate::job_protocol::BoxedSidecarJobProtocolEngine;
use crate::lease::GateDecisionLease;
use crate::ledger::{AuditLedgerEntry, LedgerHealthSnapshot, LedgerVerificationStatus};
use crate::policy::AuthorityPolicyManifest;
use crate::promotion::{PromotionMetrics, PromotionRequest};
use crate::quorum::{
    current_unix_timestamp, GovernanceEngine, ProposalEvaluationResult, WeightGateEvaluationResult,
    WeightGateStateSnapshot, DEFAULT_WEIGHT_GATE_ID,
};
use crate::receipt::EvaluationReceipt;
use arkhe_ann_spec::RsiEvidenceBundle;
use arkhe_core::{
    AddressCheckEvidence, CallToken, Digest32, JobDescriptor, JobProtocolError, JobReceipt,
    JobRecord, WorkerTerminationProof,
};
use arkhe_crypto::RsiAdmissionCertificate;
use arkhe_metacognition::{
    GatePolicy as WeightGatePolicy, GateProposal as WeightGateProposal, WeightPayload,
};
use arkhe_openclaw::{
    BftVote, GovernanceExecutionPermit, HumanQuorumAttestation, SelfImprovementProposal,
};
pub use arkhe_safety_transport::HardenedUnixListenerConfig;
use arkhe_safety_transport::{
    HardenedConnectionGuard, HardenedUnixConnection, HardenedUnixListener, TransportError,
};
use opentelemetry::KeyValue;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::{watch, RwLock};

/// Maximum single IPC NDJSON frame size (4 MiB).
pub const MAX_IPC_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Limite máximo estrito (1 MiB) para quadros IPC de propostas de atualização de pesos.
pub const MAX_WEIGHT_PAYLOAD_BYTES: usize = 1024 * 1024;

/// Limite padrão de entradas retornadas em `IpcRequest::GetAuditLedger` quando `limit` não é informado.
pub const DEFAULT_AUDIT_LEDGER_PAGE_LIMIT: usize = 1_000;

/// Limite máximo absoluto de entradas por página em `IpcRequest::GetAuditLedger`.
pub const MAX_AUDIT_LEDGER_PAGE_LIMIT: usize = 10_000;

/// Versão atual do protocolo IPC do governance-sidecar.
pub const IPC_PROTOCOL_VERSION: u16 = 2;

/// Periodicidade padrão da verificação em segundo plano da cadeia do ledger de auditoria.
pub const DEFAULT_LEDGER_VERIFY_INTERVAL: Duration = Duration::from_secs(30);

/// Tempo limite padrão do cliente IPC ao comunicar-se com o governance-sidecar.
pub const DEFAULT_IPC_CLIENT_TIMEOUT: Duration = Duration::from_secs(10);

/// Permissões POSIX padrão aplicadas ao socket Unix do `SidecarServer` (`0o600`).
pub const DEFAULT_IPC_SOCKET_MODE: u32 = arkhe_safety_transport::DEFAULT_HARDENED_SOCKET_MODE;

/// Limite padrão de conexões IPC concorrentes atendidas pelo `SidecarServer`.
pub const DEFAULT_IPC_MAX_CONCURRENT_CONNECTIONS: usize =
    arkhe_safety_transport::DEFAULT_UDS_MAX_CONCURRENT_CLIENTS;

/// Tempo limite padrão de leitura por quadro NDJSON no servidor IPC.
pub const DEFAULT_IPC_SERVER_READ_TIMEOUT: Duration =
    arkhe_safety_transport::DEFAULT_UDS_IDLE_READ_TIMEOUT;

/// Limites e política de controle de acesso fail-closed do servidor IPC Unix (`SidecarServer`),
/// delegados diretamente a [`HardenedUnixListenerConfig`].
pub type SidecarIpcLimits = HardenedUnixListenerConfig;

fn default_ipc_protocol_version() -> u16 {
    IPC_PROTOCOL_VERSION
}

fn default_weight_gate_id() -> String {
    DEFAULT_WEIGHT_GATE_ID.to_string()
}

/// Entrada verificável exigida em `IpcRequest::ConfirmJobStopped` para concluir a transição
/// `HALT_REQUESTED / HALT_ACK -> STOPPED` (`I-15`, `P2P-AC27`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum JobStopConfirmationInput {
    /// Prova assinada criptograficamente pelo worker confirmando encerramento efetivo.
    SignedWorkerTermination { proof: WorkerTerminationProof },
    /// Expiração confirmada do lease do `CallToken` acompanhada de digest de evidência de isolamento.
    LeaseExpiredWithIsolation { isolation_evidence_digest: Digest32 },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum IpcRequest {
    Health,
    EvaluateGate {
        runtime_id: String,
        checkpoint_digest: String,
        profile: MetacognitiveProfile,
        constraint_outcomes: BTreeMap<String, VerificationOutcome>,
        #[serde(default)]
        evidence_bundle: Option<RsiEvidenceBundle>,
        #[serde(default)]
        evaluation_receipt: Option<Box<EvaluationReceipt>>,
    },
    RecordRollback {
        runtime_id: String,
        checkpoint_id: String,
        checkpoint_digest: String,
        reason: String,
    },
    SubmitProposal {
        #[serde(default = "default_ipc_protocol_version")]
        protocol_version: u16,
        runtime_id: String,
        proposal: SelfImprovementProposal,
        #[serde(default)]
        admission_certificates: Vec<RsiAdmissionCertificate>,
        round: u64,
        #[serde(default)]
        evidence_bundle: Option<RsiEvidenceBundle>,
        #[serde(default)]
        bft_votes: Vec<BftVote>,
    },
    SubmitHumanQuorumSignatures {
        runtime_id: String,
        proposal_id: String,
        attestations: Vec<HumanQuorumAttestation>,
    },
    UploadWeightChunk {
        upload_id: String,
        chunk_index: usize,
        total_chunks: usize,
        chunk_hex: String,
        expected_sha256: String,
    },
    EvaluatePromotion {
        request: Box<PromotionRequest>,
    },
    VerifyEvidenceBundle {
        runtime_id: String,
        checkpoint_digest: String,
        #[serde(default)]
        evidence_bundle: Option<RsiEvidenceBundle>,
    },
    VerifyConstitutionalUpdate {
        runtime_id: String,
        checkpoint_digest: String,
        package: ConstitutionalUpdatePackage,
    },
    GetPolicyManifest,
    InitWeightGate {
        runtime_id: String,
        #[serde(default = "default_weight_gate_id")]
        gate_id: String,
        #[serde(default)]
        policy: WeightGatePolicy,
        #[serde(default)]
        initial_weights: Option<WeightPayload>,
        #[serde(default)]
        initial_model_hash: Option<String>,
    },
    EvaluateWeightProposal {
        runtime_id: String,
        #[serde(default = "default_weight_gate_id")]
        gate_id: String,
        proposal: WeightGateProposal,
    },
    GetWeightGateState {
        #[serde(default = "default_weight_gate_id")]
        gate_id: String,
    },
    GetAuditLedger {
        #[serde(default)]
        after_sequence: Option<u64>,
        #[serde(default)]
        limit: Option<usize>,
        #[serde(default)]
        verify_full: bool,
    },
    /// Etapa `CHECK_ADDRESS` de `ARKHE-JOB-PROTOCOL-v0.1` (`I-09`, `P2P-AC19`).
    CheckJobAddress {
        descriptor: JobDescriptor,
        #[serde(default)]
        now_unix: Option<u64>,
    },
    /// Etapa `CALL_TOKEN` de `ARKHE-JOB-PROTOCOL-v0.1` (`I-09`, `I-12`, `P2P-AC19..AC20`).
    IssueJobCallToken {
        job_id: String,
        nonce: String,
        #[serde(default)]
        now_unix: Option<u64>,
    },
    /// Etapa `DISPATCH` de `ARKHE-JOB-PROTOCOL-v0.1` exigindo `call_token` válido (`I-09`, `I-12`).
    DispatchJob {
        job_id: String,
        #[serde(default)]
        call_token: Option<CallToken>,
        #[serde(default)]
        now_unix: Option<u64>,
    },
    /// Etapas `VERIFY_RECEIPT -> SETTLED | QUARANTINE` de `ARKHE-JOB-PROTOCOL-v0.1` (`I-10`, `I-15`).
    VerifyJobReceipt {
        job_id: String,
        receipt: JobReceipt,
        #[serde(default)]
        now_unix: Option<u64>,
    },
    /// Parada Fase 1 (`HALT_REQUESTED`) com revogação durável em WAL (`I-15`, `P2P-AC27`).
    RequestJobHalt {
        job_id: String,
        reason: String,
        #[serde(default)]
        now_unix: Option<u64>,
    },
    /// Parada Fase 2 (`HALT_ACK`): registra aceite do worker sem transicionar para `STOPPED` (`I-15`).
    RecordJobHaltAck {
        job_id: String,
        worker_did: String,
        #[serde(default)]
        acked_at: Option<u64>,
    },
    /// Parada Fase 3 (`STOPPED`) condicionada à revogação WAL e prova/expiração verificada (`I-15`).
    ConfirmJobStopped {
        job_id: String,
        confirmation: JobStopConfirmationInput,
        #[serde(default)]
        now_unix: Option<u64>,
    },
    /// Consulta somente leitura do registro atual de um job em `ARKHE-JOB-PROTOCOL-v0.1`.
    GetJobState {
        job_id: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
#[allow(clippy::large_enum_variant)]
pub enum IpcResponse {
    Health {
        sidecar_pubkey_hex: String,
        validator_count: usize,
        human_operator_count: usize,
        human_quorum_threshold: usize,
        ledger_len: usize,
        ledger_head_hash: String,
        #[serde(default)]
        ledger_checkpoint_sequence: Option<u64>,
        #[serde(default)]
        ledger_checkpoint_digest: Option<String>,
        #[serde(default)]
        ready: bool,
        #[serde(default)]
        components: BTreeMap<String, arkhe_health::ComponentStatus>,
    },
    GateLease {
        lease: GateDecisionLease,
    },
    WeightChunkAccepted {
        upload_id: String,
        complete: bool,
    },
    PromotionEvaluated {
        lease: GateDecisionLease,
        metrics: PromotionMetrics,
    },
    PolicyManifest {
        sidecar_pubkey_hex: String,
        policy_digest: String,
        manifest: AuthorityPolicyManifest,
    },
    RollbackRecorded {
        ledger_entry_hash: String,
    },
    ProposalEvaluated {
        result: ProposalEvaluationResult,
    },
    EnvelopeVerified {
        permit: GovernanceExecutionPermit,
    },
    AuditLedger {
        chain_valid: bool,
        head_hash: String,
        entries: Vec<AuditLedgerEntry>,
    },
    WeightGateInitialized {
        state: WeightGateStateSnapshot,
    },
    WeightGateDecision {
        result: WeightGateEvaluationResult,
    },
    WeightGateState {
        state: WeightGateStateSnapshot,
    },
    JobAddressChecked {
        evidence: AddressCheckEvidence,
    },
    JobCallTokenIssued {
        token: CallToken,
    },
    JobState {
        record: Box<JobRecord>,
    },
    JobHaltUpdated {
        record: Box<JobRecord>,
        stopped: bool,
    },
    Error {
        message: String,
    },
}

impl IpcResponse {
    /// Constrói `IpcResponse::Error` preservando o código canônico literal de P2 no prefixo `[<CODE>]`.
    pub fn error_with_p2_code(
        code: crate::quorum::P2CanonicalErrorCode,
        message: impl Into<String>,
    ) -> Self {
        let msg = message.into();
        let prefix = format!("[{}]", code.as_str());
        if msg.starts_with(&prefix) {
            Self::Error { message: msg }
        } else {
            Self::Error {
                message: format!("{prefix} {msg}"),
            }
        }
    }

    /// Constrói `IpcResponse::Error` a partir de um `GovernanceError` com seu código canônico literal P2.
    pub fn from_governance_error(err: &crate::quorum::GovernanceError) -> Self {
        use crate::quorum::P2CanonicalError as _;
        Self::error_with_p2_code(err.p2_canonical_code(), err.to_string())
    }

    /// Extrai o código canônico literal de P2 de uma resposta `IpcResponse::Error`, quando presente.
    pub fn p2_canonical_code(&self) -> Option<crate::quorum::P2CanonicalErrorCode> {
        let Self::Error { message } = self else {
            return None;
        };
        if let Some(rest) = message.strip_prefix('[') {
            if let Some((candidate, _)) = rest.split_once(']') {
                if let Some(code) = crate::quorum::P2CanonicalErrorCode::from_code(candidate) {
                    return Some(code);
                }
            }
        }
        crate::quorum::P2_CANONICAL_ERROR_CODES
            .iter()
            .find(|literal| message.contains(**literal))
            .and_then(|literal| crate::quorum::P2CanonicalErrorCode::from_code(literal))
    }
}

/// Metadados imutáveis do motor e receptor `watch` para responder `IpcRequest::Health` em O(1)
/// sem adquirir o bloqueio de `GovernanceEngine`.
#[derive(Clone)]
struct HealthProbeContext {
    sidecar_pubkey_hex: String,
    validator_count: usize,
    human_operator_count: usize,
    human_quorum_threshold: usize,
    ledger_health_rx: watch::Receiver<LedgerHealthSnapshot>,
    ledger_verification_status: Arc<std::sync::RwLock<LedgerVerificationStatus>>,
}

impl HealthProbeContext {
    fn from_engine(engine: &GovernanceEngine) -> Self {
        Self {
            sidecar_pubkey_hex: engine.sidecar_pubkey_hex(),
            validator_count: engine.validator_count(),
            human_operator_count: engine.human_operator_count(),
            human_quorum_threshold: engine.human_quorum_threshold(),
            ledger_health_rx: engine.ledger_health_receiver(),
            ledger_verification_status: engine.ledger_verification_status_handle(),
        }
    }

    fn build_health_response(&self) -> IpcResponse {
        let snapshot = self.ledger_health_rx.borrow().clone();
        let verified_valid = self
            .ledger_verification_status
            .read()
            .expect("bloqueio de leitura do LedgerVerificationStatus não deve estar envenenado")
            .chain_valid;
        let chain_valid = snapshot.chain_valid && verified_valid;
        let mut components = BTreeMap::new();
        components.insert(
            "audit_ledger".to_string(),
            arkhe_health::ComponentStatus::from_ready(chain_valid),
        );
        let ledger_checkpoint_sequence = snapshot
            .latest_checkpoint
            .as_ref()
            .map(|cp| cp.checkpoint_sequence);
        let ledger_checkpoint_digest = snapshot
            .latest_checkpoint
            .as_ref()
            .map(|cp| cp.checkpoint_digest.clone());
        IpcResponse::Health {
            sidecar_pubkey_hex: self.sidecar_pubkey_hex.clone(),
            validator_count: self.validator_count,
            human_operator_count: self.human_operator_count,
            human_quorum_threshold: self.human_quorum_threshold,
            ledger_len: snapshot.len,
            ledger_head_hash: snapshot.head_hash,
            ledger_checkpoint_sequence,
            ledger_checkpoint_digest,
            ready: chain_valid,
            components,
        }
    }
}

/// Processes a single `IpcRequest` against the shared `GovernanceEngine`.
pub async fn dispatch_request(
    engine: &Arc<RwLock<GovernanceEngine>>,
    request: IpcRequest,
) -> IpcResponse {
    dispatch_request_with_health(engine, None, None, request).await
}

/// Processa uma única [`IpcRequest`] contra o `GovernanceEngine` compartilhado e um motor
/// opcional [`BoxedSidecarJobProtocolEngine`] (`ARKHE-JOB-PROTOCOL-v0.1`).
pub async fn dispatch_request_with_job_protocol(
    engine: &Arc<RwLock<GovernanceEngine>>,
    job_protocol_engine: Option<&Arc<RwLock<BoxedSidecarJobProtocolEngine>>>,
    request: IpcRequest,
) -> IpcResponse {
    dispatch_request_with_health(engine, None, job_protocol_engine, request).await
}

async fn dispatch_request_with_health(
    engine: &Arc<RwLock<GovernanceEngine>>,
    health_ctx: Option<&HealthProbeContext>,
    job_protocol_engine: Option<&Arc<RwLock<BoxedSidecarJobProtocolEngine>>>,
    request: IpcRequest,
) -> IpcResponse {
    let start = Instant::now();
    let rpc_method = match &request {
        IpcRequest::Health => "health",
        IpcRequest::EvaluateGate { .. } => "evaluate_gate",
        IpcRequest::RecordRollback { .. } => "record_rollback",
        IpcRequest::SubmitProposal { .. } => "submit_proposal",
        IpcRequest::SubmitHumanQuorumSignatures { .. } => "submit_human_quorum_signatures",
        IpcRequest::UploadWeightChunk { .. } => "upload_weight_chunk",
        IpcRequest::EvaluatePromotion { .. } => "evaluate_promotion",
        IpcRequest::VerifyEvidenceBundle { .. } => "verify_evidence_bundle",
        IpcRequest::VerifyConstitutionalUpdate { .. } => "verify_constitutional_update",
        IpcRequest::GetPolicyManifest => "get_policy_manifest",
        IpcRequest::InitWeightGate { .. } => "init_weight_gate",
        IpcRequest::EvaluateWeightProposal { .. } => "evaluate_weight_proposal",
        IpcRequest::GetWeightGateState { .. } => "get_weight_gate_state",
        IpcRequest::GetAuditLedger { .. } => "get_audit_ledger",
        IpcRequest::CheckJobAddress { .. } => "check_job_address",
        IpcRequest::IssueJobCallToken { .. } => "issue_job_call_token",
        IpcRequest::DispatchJob { .. } => "dispatch_job",
        IpcRequest::VerifyJobReceipt { .. } => "verify_job_receipt",
        IpcRequest::RequestJobHalt { .. } => "request_job_halt",
        IpcRequest::RecordJobHaltAck { .. } => "record_job_halt_ack",
        IpcRequest::ConfirmJobStopped { .. } => "confirm_job_stopped",
        IpcRequest::GetJobState { .. } => "get_job_state",
    };
    let response = match request {
        IpcRequest::Health => {
            if let Ok(guard) = engine.try_read() {
                if let Some(ledger_guard) = guard.try_ledger() {
                    let cached_valid = guard.ledger_verification_status().chain_valid;
                    match ledger_guard.verify_tail_since_checkpoint() {
                        Err(err) => {
                            let ledger_len = ledger_guard.len();
                            let ledger_head_hash = ledger_guard.head_hash().to_hex();
                            let latest_checkpoint = ledger_guard.latest_checkpoint().cloned();
                            drop(ledger_guard);
                            guard.set_ledger_verification_status(
                                LedgerVerificationStatus::invalid(
                                    ledger_len,
                                    ledger_head_hash.clone(),
                                    err.to_string(),
                                ),
                            );
                            let mut components = BTreeMap::new();
                            components.insert(
                                "audit_ledger".to_string(),
                                arkhe_health::ComponentStatus::Unavailable,
                            );
                            IpcResponse::Health {
                                sidecar_pubkey_hex: guard.sidecar_pubkey_hex(),
                                validator_count: guard.validator_count(),
                                human_operator_count: guard.human_operator_count(),
                                human_quorum_threshold: guard.human_quorum_threshold(),
                                ledger_len,
                                ledger_head_hash,
                                ledger_checkpoint_sequence: latest_checkpoint
                                    .as_ref()
                                    .map(|cp| cp.checkpoint_sequence),
                                ledger_checkpoint_digest: latest_checkpoint
                                    .map(|cp| cp.checkpoint_digest),
                                ready: false,
                                components,
                            }
                        }
                        Ok(snapshot) => {
                            let ledger_len = snapshot.len as usize;
                            let ledger_head_hash = snapshot.head_hash.to_hex();
                            let ledger_checkpoint_sequence = snapshot
                                .latest_checkpoint
                                .as_ref()
                                .map(|cp| cp.checkpoint_sequence);
                            let ledger_checkpoint_digest = snapshot
                                .latest_checkpoint
                                .as_ref()
                                .map(|cp| cp.checkpoint_digest.clone());
                            drop(ledger_guard);
                            let mut components = BTreeMap::new();
                            components.insert(
                                "audit_ledger".to_string(),
                                arkhe_health::ComponentStatus::from_ready(cached_valid),
                            );
                            IpcResponse::Health {
                                sidecar_pubkey_hex: guard.sidecar_pubkey_hex(),
                                validator_count: guard.validator_count(),
                                human_operator_count: guard.human_operator_count(),
                                human_quorum_threshold: guard.human_quorum_threshold(),
                                ledger_len,
                                ledger_head_hash,
                                ledger_checkpoint_sequence,
                                ledger_checkpoint_digest,
                                ready: cached_valid,
                                components,
                            }
                        }
                    }
                } else if let Some(ctx) = health_ctx {
                    ctx.build_health_response()
                } else {
                    HealthProbeContext::from_engine(&guard).build_health_response()
                }
            } else if let Some(ctx) = health_ctx {
                ctx.build_health_response()
            } else {
                let guard = engine.read().await;
                HealthProbeContext::from_engine(&guard).build_health_response()
            }
        }
        IpcRequest::GetPolicyManifest => {
            let guard = engine.read().await;
            match guard.policy_manifest().try_digest_hex() {
                Ok(policy_digest) => IpcResponse::PolicyManifest {
                    sidecar_pubkey_hex: guard.sidecar_pubkey_hex(),
                    policy_digest,
                    manifest: guard.policy_manifest().clone(),
                },
                Err(err) => IpcResponse::Error {
                    message: format!(
                        "Falha ao calcular digest canônico do manifesto de política: {err}"
                    ),
                },
            }
        }
        IpcRequest::GetWeightGateState { gate_id } => {
            let guard = engine.read().await;
            match guard.weight_gate_state(&gate_id) {
                Ok(state) => IpcResponse::WeightGateState { state },
                Err(err) => IpcResponse::from_governance_error(&err),
            }
        }
        IpcRequest::GetAuditLedger {
            after_sequence,
            limit,
            verify_full,
        } => {
            let effective_limit = limit
                .unwrap_or(DEFAULT_AUDIT_LEDGER_PAGE_LIMIT)
                .min(MAX_AUDIT_LEDGER_PAGE_LIMIT);
            let fetched = {
                let guard = engine.read().await;
                let cached_valid = guard.ledger_verification_status().chain_valid;
                let ledger = guard.ledger();
                let entries_result = ledger.list_entries(after_sequence, Some(effective_limit));
                match entries_result {
                    Ok(entries) => {
                        let (tail_valid, head_hash) = if verify_full {
                            (cached_valid, ledger.head_hash().to_hex())
                        } else {
                            match ledger.verify_tail_since_checkpoint() {
                                Ok(snapshot) => (cached_valid, snapshot.head_hash.to_hex()),
                                Err(_) => (false, ledger.head_hash().to_hex()),
                            }
                        };
                        drop(ledger);
                        Ok((guard.ledger_arc(), head_hash, entries, tail_valid))
                    }
                    Err(err) => Err(err.to_string()),
                }
            };
            match fetched {
                Err(message) => IpcResponse::Error { message },
                Ok((ledger_arc, head_hash, entries, tail_valid)) => {
                    if verify_full {
                        match tokio::task::spawn_blocking(move || {
                            let guard = ledger_arc.lock().map_err(|_| {
                                "Bloqueio do AuditLedger corrompido durante verificação completa"
                                    .to_string()
                            })?;
                            Ok::<bool, String>(
                                guard.verify_tail_since_checkpoint().is_ok()
                                    && guard.verify_chain().is_ok(),
                            )
                        })
                        .await
                        {
                            Ok(Ok(chain_valid)) => IpcResponse::AuditLedger {
                                chain_valid,
                                head_hash,
                                entries,
                            },
                            Ok(Err(message)) => IpcResponse::Error { message },
                            Err(err) => IpcResponse::Error {
                                message: format!(
                                    "Falha ao executar verificação completa do ledger em segundo plano: {err}"
                                ),
                            },
                        }
                    } else {
                        IpcResponse::AuditLedger {
                            chain_valid: tail_valid,
                            head_hash,
                            entries,
                        }
                    }
                }
            }
        }
        IpcRequest::GetJobState { job_id } => {
            let Some(job_engine) = job_protocol_engine else {
                return IpcResponse::Error {
                    message: "FAIL_CLOSED: motor ARKHE-JOB-PROTOCOL-v0.1 não configurado no governance-sidecar"
                        .to_string(),
                };
            };
            let guard = job_engine.read().await;
            match guard.job(&job_id) {
                Some(record) => IpcResponse::JobState {
                    record: Box::new(record.clone()),
                },
                None => IpcResponse::Error {
                    message: JobProtocolError::JobNotFound { job_id }.to_string(),
                },
            }
        }
        job_request @ (IpcRequest::CheckJobAddress { .. }
        | IpcRequest::IssueJobCallToken { .. }
        | IpcRequest::DispatchJob { .. }
        | IpcRequest::VerifyJobReceipt { .. }
        | IpcRequest::RequestJobHalt { .. }
        | IpcRequest::RecordJobHaltAck { .. }
        | IpcRequest::ConfirmJobStopped { .. }) => {
            let Some(job_engine) = job_protocol_engine else {
                return IpcResponse::Error {
                    message: "FAIL_CLOSED: motor ARKHE-JOB-PROTOCOL-v0.1 não configurado no governance-sidecar"
                        .to_string(),
                };
            };
            let mut guard = Arc::clone(job_engine).write_owned().await;
            match tokio::task::spawn_blocking(move || {
                dispatch_job_protocol_request(&mut guard, job_request)
            })
            .await
            {
                Ok(resp) => resp,
                Err(err) => IpcResponse::Error {
                    message: format!(
                        "falha na tarefa bloqueante do protocolo de jobs do governance-sidecar: {err}"
                    ),
                },
            }
        }
        mutating_request => {
            let mut guard = Arc::clone(engine).write_owned().await;
            match tokio::task::spawn_blocking(move || {
                dispatch_mutating_request(&mut guard, mutating_request)
            })
            .await
            {
                Ok(resp) => resp,
                Err(err) => IpcResponse::Error {
                    message: format!("falha na tarefa bloqueante do governance-sidecar: {err}"),
                },
            }
        }
    };
    let status = arkhe_telemetry::rpc_status(!matches!(response, IpcResponse::Error { .. }));
    arkhe_telemetry::record_rpc_duration(rpc_method, status, start.elapsed());
    arkhe_telemetry::meter("governance-sidecar")
        .u64_counter("governance.sidecar.requests")
        .with_description("Total governance-sidecar Unix IPC requests handled")
        .build()
        .add(
            1,
            &[
                KeyValue::new("rpc.method", rpc_method),
                KeyValue::new("rpc.status", status),
            ],
        );
    response
}

fn dispatch_mutating_request(guard: &mut GovernanceEngine, request: IpcRequest) -> IpcResponse {
    match request {
        IpcRequest::EvaluateGate {
            runtime_id,
            checkpoint_digest,
            profile,
            constraint_outcomes,
            evidence_bundle,
            evaluation_receipt,
        } => {
            let result = if let Some(receipt) = evaluation_receipt.as_deref() {
                guard.evaluate_gate_attested(
                    &runtime_id,
                    &checkpoint_digest,
                    receipt,
                    evidence_bundle.as_ref(),
                )
            } else {
                guard.evaluate_gate(
                    &runtime_id,
                    &checkpoint_digest,
                    &profile,
                    &constraint_outcomes,
                    evidence_bundle.as_ref(),
                )
            };
            match result {
                Ok(lease) => IpcResponse::GateLease { lease },
                Err(err) => IpcResponse::from_governance_error(&err),
            }
        }
        IpcRequest::RecordRollback {
            runtime_id,
            checkpoint_id,
            checkpoint_digest,
            reason,
        } => {
            match guard.record_rollback(&runtime_id, &checkpoint_id, &checkpoint_digest, &reason) {
                Ok(ledger_entry_hash) => IpcResponse::RollbackRecorded { ledger_entry_hash },
                Err(err) => IpcResponse::from_governance_error(&err),
            }
        }
        IpcRequest::SubmitProposal {
            protocol_version: _,
            runtime_id,
            proposal,
            admission_certificates,
            round,
            evidence_bundle,
            bft_votes,
        } => match guard.submit_proposal(
            &runtime_id,
            proposal,
            admission_certificates,
            round,
            evidence_bundle.as_ref(),
            bft_votes,
        ) {
            Ok(result) => IpcResponse::ProposalEvaluated { result },
            Err(err) => IpcResponse::from_governance_error(&err),
        },
        IpcRequest::SubmitHumanQuorumSignatures {
            runtime_id,
            proposal_id,
            attestations,
        } => match guard.submit_human_quorum_signatures(&runtime_id, &proposal_id, attestations) {
            Ok(result) => IpcResponse::ProposalEvaluated { result },
            Err(err) => IpcResponse::from_governance_error(&err),
        },
        IpcRequest::UploadWeightChunk {
            upload_id,
            chunk_index,
            total_chunks,
            chunk_hex,
            expected_sha256,
        } => match guard.upload_weight_chunk(
            &upload_id,
            chunk_index,
            total_chunks,
            &chunk_hex,
            &expected_sha256,
        ) {
            Ok(complete) => IpcResponse::WeightChunkAccepted {
                upload_id,
                complete,
            },
            Err(err) => IpcResponse::from_governance_error(&err),
        },
        IpcRequest::EvaluatePromotion { request } => match guard.evaluate_promotion(*request) {
            Ok((lease, metrics)) => IpcResponse::PromotionEvaluated { lease, metrics },
            Err(err) => IpcResponse::from_governance_error(&err),
        },
        IpcRequest::VerifyEvidenceBundle {
            runtime_id,
            checkpoint_digest,
            evidence_bundle,
        } => match guard.verify_evidence_bundle_lease(
            &runtime_id,
            &checkpoint_digest,
            evidence_bundle.as_ref(),
        ) {
            Ok(lease) => IpcResponse::GateLease { lease },
            Err(err) => IpcResponse::from_governance_error(&err),
        },
        IpcRequest::VerifyConstitutionalUpdate {
            runtime_id,
            checkpoint_digest,
            package,
        } => match guard.verify_constitutional_update_lease(
            &runtime_id,
            &checkpoint_digest,
            &package,
        ) {
            Ok(lease) => IpcResponse::GateLease { lease },
            Err(err) => IpcResponse::from_governance_error(&err),
        },
        IpcRequest::InitWeightGate {
            runtime_id: _,
            gate_id,
            policy,
            initial_weights,
            initial_model_hash,
        } => match guard.init_weight_gate(
            &gate_id,
            policy,
            initial_weights.as_ref(),
            initial_model_hash,
        ) {
            Ok(state) => IpcResponse::WeightGateInitialized { state },
            Err(err) => IpcResponse::from_governance_error(&err),
        },
        IpcRequest::EvaluateWeightProposal {
            runtime_id,
            gate_id,
            proposal,
        } => match guard.evaluate_weight_proposal(&runtime_id, &gate_id, &proposal) {
            Ok(result) => IpcResponse::WeightGateDecision { result },
            Err(err) => IpcResponse::from_governance_error(&err),
        },
        IpcRequest::Health
        | IpcRequest::GetPolicyManifest
        | IpcRequest::GetWeightGateState { .. }
        | IpcRequest::GetAuditLedger { .. }
        | IpcRequest::CheckJobAddress { .. }
        | IpcRequest::IssueJobCallToken { .. }
        | IpcRequest::DispatchJob { .. }
        | IpcRequest::VerifyJobReceipt { .. }
        | IpcRequest::RequestJobHalt { .. }
        | IpcRequest::RecordJobHaltAck { .. }
        | IpcRequest::ConfirmJobStopped { .. }
        | IpcRequest::GetJobState { .. } => {
            unreachable!("rotas somente leitura ou de job_protocol tratadas fora de dispatch_mutating_request")
        }
    }
}

fn dispatch_job_protocol_request(
    job_engine: &mut BoxedSidecarJobProtocolEngine,
    request: IpcRequest,
) -> IpcResponse {
    match request {
        IpcRequest::CheckJobAddress {
            descriptor,
            now_unix,
        } => {
            let now = now_unix.unwrap_or_else(current_unix_timestamp);
            let job_id = descriptor.job_id.clone();
            if job_engine.job(&job_id).is_none() {
                if let Err(err) = job_engine.discover(descriptor) {
                    return IpcResponse::Error {
                        message: err.to_string(),
                    };
                }
                if let Err(err) = job_engine.negotiate(&job_id) {
                    return IpcResponse::Error {
                        message: err.to_string(),
                    };
                }
            }
            match job_engine.check_address(&job_id, now) {
                Ok(evidence) => IpcResponse::JobAddressChecked {
                    evidence: evidence.clone(),
                },
                Err(err) => IpcResponse::Error {
                    message: err.to_string(),
                },
            }
        }
        IpcRequest::IssueJobCallToken {
            job_id,
            nonce,
            now_unix,
        } => {
            let now = now_unix.unwrap_or_else(current_unix_timestamp);
            match job_engine.issue_call_token(&job_id, &nonce, now) {
                Ok(token) => IpcResponse::JobCallTokenIssued { token },
                Err(err) => IpcResponse::Error {
                    message: err.to_string(),
                },
            }
        }
        IpcRequest::DispatchJob {
            job_id,
            call_token,
            now_unix,
        } => {
            let Some(token) = call_token else {
                return IpcResponse::Error {
                    message: JobProtocolError::InvalidCallToken {
                        job_id,
                        reason: "call_token obrigatório ausente em DispatchJob (I-09)".to_string(),
                    }
                    .to_string(),
                };
            };
            let now = now_unix.unwrap_or_else(current_unix_timestamp);
            match job_engine.dispatch(&job_id, &token, now) {
                Ok(record) => IpcResponse::JobState {
                    record: Box::new(record.clone()),
                },
                Err(err) => IpcResponse::Error {
                    message: err.to_string(),
                },
            }
        }
        IpcRequest::VerifyJobReceipt {
            job_id,
            receipt,
            now_unix,
        } => {
            let now = now_unix.unwrap_or_else(current_unix_timestamp);
            match job_engine.verify_receipt_and_settle(&job_id, receipt, now) {
                Ok(record) => IpcResponse::JobState {
                    record: Box::new(record.clone()),
                },
                Err(err) => IpcResponse::Error {
                    message: err.to_string(),
                },
            }
        }
        IpcRequest::RequestJobHalt {
            job_id,
            reason,
            now_unix,
        } => {
            let now = now_unix.unwrap_or_else(current_unix_timestamp);
            match job_engine.request_halt(&job_id, &reason, now) {
                Ok(record) => IpcResponse::JobHaltUpdated {
                    stopped: record.is_stopped(),
                    record: Box::new(record.clone()),
                },
                Err(err) => IpcResponse::Error {
                    message: err.to_string(),
                },
            }
        }
        IpcRequest::RecordJobHaltAck {
            job_id,
            worker_did,
            acked_at,
        } => {
            let ack_ts = acked_at.unwrap_or_else(current_unix_timestamp);
            match job_engine.record_halt_ack(&job_id, &worker_did, ack_ts) {
                Ok(record) => IpcResponse::JobHaltUpdated {
                    stopped: record.is_stopped(),
                    record: Box::new(record.clone()),
                },
                Err(err) => IpcResponse::Error {
                    message: err.to_string(),
                },
            }
        }
        IpcRequest::ConfirmJobStopped {
            job_id,
            confirmation,
            now_unix,
        } => {
            let now = now_unix.unwrap_or_else(current_unix_timestamp);
            let result = match confirmation {
                JobStopConfirmationInput::SignedWorkerTermination { proof } => {
                    job_engine.confirm_stopped_with_worker_proof(&job_id, proof, now)
                }
                JobStopConfirmationInput::LeaseExpiredWithIsolation {
                    isolation_evidence_digest,
                } => job_engine.confirm_stopped_with_lease_expiry(
                    &job_id,
                    isolation_evidence_digest,
                    now,
                ),
            };
            match result {
                Ok(record) => IpcResponse::JobHaltUpdated {
                    stopped: record.is_stopped(),
                    record: Box::new(record.clone()),
                },
                Err(err) => IpcResponse::Error {
                    message: err.to_string(),
                },
            }
        }
        _ => unreachable!("somente requisições mutantes de job_protocol devem chegar aqui"),
    }
}

fn transport_error_to_io(err: TransportError) -> std::io::Error {
    let kind = match &err {
        TransportError::SocketPermissions { .. } | TransportError::UnauthorizedPeerUid { .. } => {
            std::io::ErrorKind::PermissionDenied
        }
        TransportError::EmptyUidPolicy | TransportError::InvalidLimits(_) => {
            std::io::ErrorKind::InvalidInput
        }
        TransportError::ReadTimeout { .. } => std::io::ErrorKind::TimedOut,
        TransportError::Disconnected(_) => std::io::ErrorKind::UnexpectedEof,
        TransportError::UnsupportedPlatform => std::io::ErrorKind::Unsupported,
        _ => std::io::ErrorKind::Other,
    };
    std::io::Error::new(kind, err.to_string())
}

/// Servidor IPC sobre Unix Domain Socket endurecido para o governance-sidecar.
pub struct SidecarServer {
    socket_path: PathBuf,
    listener: HardenedUnixListener,
    engine: Arc<RwLock<GovernanceEngine>>,
    job_protocol_engine: Option<Arc<RwLock<BoxedSidecarJobProtocolEngine>>>,
    verify_interval: Duration,
    health_ctx: HealthProbeContext,
    pending_config_error: Option<TransportError>,
}

impl SidecarServer {
    /// Vincula um socket Unix endurecido (`0o600`, `SO_PEERCRED`, semáforo e `read_timeout`)
    /// em `socket_path` utilizando a configuração padrão fail-closed.
    pub fn bind<P: AsRef<Path>>(socket_path: P, engine: GovernanceEngine) -> std::io::Result<Self> {
        Self::bind_with_listener_config(socket_path, engine, HardenedUnixListenerConfig::default())
    }

    /// Vincula um socket Unix endurecido em `socket_path` com [`HardenedUnixListenerConfig`]
    /// explícito.
    pub fn bind_with_listener_config<P: AsRef<Path>>(
        socket_path: P,
        engine: GovernanceEngine,
        listener_config: HardenedUnixListenerConfig,
    ) -> std::io::Result<Self> {
        let socket_path = socket_path.as_ref().to_path_buf();
        let listener = HardenedUnixListener::bind(&socket_path, listener_config)
            .map_err(transport_error_to_io)?;
        let health_ctx = HealthProbeContext::from_engine(&engine);
        Ok(Self {
            socket_path,
            listener,
            engine: Arc::new(RwLock::new(engine)),
            job_protocol_engine: None,
            verify_interval: DEFAULT_LEDGER_VERIFY_INTERVAL,
            health_ctx,
            pending_config_error: None,
        })
    }

    /// Binds a Unix domain socket at `socket_path` attaching an optional bounded RISC Zero
    /// `BftQuorumProofDispatcher` to `engine`.
    #[cfg(feature = "risc0-prover")]
    pub fn bind_with_bft_proof_dispatcher<P: AsRef<Path>>(
        socket_path: P,
        engine: GovernanceEngine,
        dispatcher: Option<Arc<crate::zk_prover::BftQuorumProofDispatcher>>,
    ) -> std::io::Result<Self> {
        Self::bind(socket_path, engine.with_bft_proof_dispatcher(dispatcher))
    }

    /// Conecta o motor [`BoxedSidecarJobProtocolEngine`] (`ARKHE-JOB-PROTOCOL-v0.1`) aos
    /// handlers IPC reais do [`SidecarServer`].
    pub fn with_job_protocol_engine(
        mut self,
        job_protocol_engine: BoxedSidecarJobProtocolEngine,
    ) -> Self {
        self.job_protocol_engine = Some(Arc::new(RwLock::new(job_protocol_engine)));
        self
    }

    /// Configures the cadence of the background blocking `AuditLedger` verification task.
    pub fn with_verify_interval(mut self, interval: Duration) -> Self {
        self.verify_interval = interval.max(Duration::from_millis(1));
        self
    }

    /// Configura os limites de controle de acesso (`SO_PEERCRED`, modo do socket), concorrência e
    /// timeout de leitura do servidor IPC via [`HardenedUnixListener`].
    pub fn with_ipc_limits(mut self, limits: SidecarIpcLimits) -> Self {
        if let Err(err) = limits.validate() {
            self.pending_config_error = Some(err);
            return self;
        }
        match self.listener.with_config(limits) {
            Ok(listener) => {
                self.listener = listener;
                self.pending_config_error = None;
                self
            }
            Err(_) => {
                unreachable!("limits.validate() já validou a configuração acima")
            }
        }
    }

    /// Retorna os limites IPC configurados para este servidor.
    pub fn ipc_limits(&self) -> &SidecarIpcLimits {
        self.listener.config()
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn engine(&self) -> Arc<RwLock<GovernanceEngine>> {
        Arc::clone(&self.engine)
    }

    /// Retorna referência compartilhada ao motor `ARKHE-JOB-PROTOCOL-v0.1`, quando configurado.
    pub fn job_protocol_engine(&self) -> Option<Arc<RwLock<BoxedSidecarJobProtocolEngine>>> {
        self.job_protocol_engine.as_ref().map(Arc::clone)
    }

    /// Executa o loop de aceite IPC até receber o sinal de encerramento `shutdown`,
    /// removendo o arquivo de socket Unix na saída limpa.
    pub async fn serve(self, shutdown: tokio::sync::oneshot::Receiver<()>) -> std::io::Result<()> {
        self.serve_with_shutdown(async move {
            let _ = shutdown.await;
        })
        .await
    }

    /// Executa o loop de aceite IPC até concluir o futuro `shutdown`, removendo o socket Unix ao sair.
    pub async fn serve_with_shutdown<F>(self, shutdown: F) -> std::io::Result<()>
    where
        F: std::future::Future<Output = ()>,
    {
        let Self {
            socket_path,
            listener,
            engine,
            job_protocol_engine,
            verify_interval,
            health_ctx,
            pending_config_error,
        } = self;
        if let Some(err) = pending_config_error {
            return Err(transport_error_to_io(err));
        }

        let (verifier_shutdown_tx, verifier_shutdown_rx) = tokio::sync::watch::channel(false);
        let verifier_handle =
            spawn_ledger_verifier(Arc::clone(&engine), verify_interval, verifier_shutdown_rx);

        let serve_engine = Arc::clone(&engine);
        let serve_job_engine = job_protocol_engine.clone();
        let serve_health_ctx = health_ctx.clone();
        let result = listener
            .serve_with_shutdown(shutdown, move |conn| {
                let engine = Arc::clone(&serve_engine);
                let job_protocol_engine = serve_job_engine.as_ref().map(Arc::clone);
                let health_ctx = serve_health_ctx.clone();
                async move {
                    let _ =
                        handle_hardened_connection(conn, engine, job_protocol_engine, health_ctx)
                            .await;
                }
            })
            .await
            .map_err(transport_error_to_io);

        let _ = verifier_shutdown_tx.send(true);
        let _ = verifier_handle.await;

        if socket_path.exists() {
            let _ = std::fs::remove_file(&socket_path);
        }
        result
    }
}

fn spawn_ledger_verifier(
    engine: Arc<RwLock<GovernanceEngine>>,
    verify_interval: Duration,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(verify_interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = interval.tick() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    let ledger_arc = {
                        let guard = engine.read().await;
                        guard.ledger_arc()
                    };
                    let verify_task = tokio::task::spawn_blocking(move || {
                        let guard = match ledger_arc.lock() {
                            Ok(g) => g,
                            Err(_) => {
                                return LedgerVerificationStatus::invalid(
                                    0,
                                    arkhe_core::Digest32::ZERO.to_hex(),
                                    "bloqueio do AuditLedger corrompido durante verificação periódica"
                                        .to_string(),
                                );
                            }
                        };
                        let len = guard.len();
                        let head_hex = guard.head_hash().to_hex();
                        if let Err(err) = guard.verify_tail_since_checkpoint() {
                            return LedgerVerificationStatus::invalid(
                                len,
                                head_hex,
                                err.to_string(),
                            );
                        }
                        match guard.verify_chain() {
                            Ok(()) => LedgerVerificationStatus::valid(len, head_hex),
                            Err(err) => {
                                LedgerVerificationStatus::invalid(len, head_hex, err.to_string())
                            }
                        }
                    });
                    tokio::pin!(verify_task);
                    tokio::select! {
                        changed = shutdown_rx.changed() => {
                            let _ = (&mut verify_task).await;
                            if changed.is_err() || *shutdown_rx.borrow() {
                                break;
                            }
                        }
                        verify_res = &mut verify_task => {
                            match verify_res {
                                Ok(status) => {
                                    if !status.chain_valid {
                                        tracing::error!(
                                            service = "governance-sidecar",
                                            verified_len = status.verified_len,
                                            error = status.last_error.as_deref().unwrap_or("unknown"),
                                            "Verificação periódica do ledger de auditoria detectou violação de integridade"
                                        );
                                    }
                                    let guard = engine.read().await;
                                    guard.set_ledger_verification_status(status);
                                }
                                Err(err) => {
                                    tracing::error!(
                                        service = "governance-sidecar",
                                        error = %err,
                                        "Tarefa bloqueante de verificação do ledger falhou"
                                    );
                                    let guard = engine.read().await;
                                    let current = guard.ledger_verification_status();
                                    guard.set_ledger_verification_status(
                                        LedgerVerificationStatus::invalid(
                                            current.verified_len,
                                            current.head_hash,
                                            format!("falha na tarefa bloqueante de verificação: {err}"),
                                        ),
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    })
}

const IPC_SERIALIZATION_FALLBACK_JSON: &str =
    r#"{"status":"error","message":"Falha interna ao serializar resposta IPC."}"#;

fn encode_ipc_response(response: &IpcResponse) -> String {
    match serde_json::to_string(response) {
        Ok(encoded) => encoded,
        Err(err) => {
            tracing::error!(
                service = "governance-sidecar",
                error = %err,
                "Falha ao serializar resposta IPC; utilizando fallback JSON estático"
            );
            IPC_SERIALIZATION_FALLBACK_JSON.to_string()
        }
    }
}

async fn handle_hardened_connection(
    conn: HardenedUnixConnection,
    engine: Arc<RwLock<GovernanceEngine>>,
    job_protocol_engine: Option<Arc<RwLock<BoxedSidecarJobProtocolEngine>>>,
    health_ctx: HealthProbeContext,
) -> std::io::Result<()> {
    let (reader, writer, guard) = conn.into_split();
    handle_connection_loop(
        reader,
        writer,
        Some(guard),
        engine,
        job_protocol_engine,
        health_ctx,
    )
    .await
}

#[cfg(test)]
async fn handle_connection(
    stream: UnixStream,
    engine: Arc<RwLock<GovernanceEngine>>,
    job_protocol_engine: Option<Arc<RwLock<BoxedSidecarJobProtocolEngine>>>,
    health_ctx: HealthProbeContext,
) -> std::io::Result<()> {
    let (reader, writer) = stream.into_split();
    handle_connection_loop(
        reader,
        writer,
        None,
        engine,
        job_protocol_engine,
        health_ctx,
    )
    .await
}

async fn handle_connection_loop(
    reader: tokio::net::unix::OwnedReadHalf,
    mut writer: tokio::net::unix::OwnedWriteHalf,
    guard: Option<HardenedConnectionGuard>,
    engine: Arc<RwLock<GovernanceEngine>>,
    job_protocol_engine: Option<Arc<RwLock<BoxedSidecarJobProtocolEngine>>>,
    health_ctx: HealthProbeContext,
) -> std::io::Result<()> {
    let mut buf_reader = BufReader::new(reader);
    let mut raw_line = Vec::new();

    loop {
        let n = if let Some(ref conn_guard) = guard {
            conn_guard
                .read_frame_line(&mut buf_reader, &mut raw_line, MAX_IPC_FRAME_BYTES)
                .await
                .map_err(transport_error_to_io)?
        } else {
            raw_line.clear();
            (&mut buf_reader)
                .take((MAX_IPC_FRAME_BYTES + 1) as u64)
                .read_until(b'\n', &mut raw_line)
                .await?
        };
        if n == 0 {
            break;
        }
        if raw_line.len() > MAX_IPC_FRAME_BYTES {
            let err_resp = IpcResponse::Error {
                message: "Quadro IPC excede o limite máximo permitido.".to_string(),
            };
            let encoded = encode_ipc_response(&err_resp);
            writer.write_all(encoded.as_bytes()).await?;
            writer.write_all(b"\n").await?;
            writer.flush().await?;
            break;
        }

        let line = match std::str::from_utf8(&raw_line) {
            Ok(s) => s.trim(),
            Err(err) => {
                let err_resp = IpcResponse::Error {
                    message: format!("Quadro IPC UTF-8 inválido: {err}"),
                };
                let encoded = encode_ipc_response(&err_resp);
                writer.write_all(encoded.as_bytes()).await?;
                writer.write_all(b"\n").await?;
                writer.flush().await?;
                continue;
            }
        };

        let response = match arkhe_core::from_strict_json_slice::<IpcRequest>(line.as_bytes()) {
            Ok(req) => {
                let is_weight_route = matches!(
                    req,
                    IpcRequest::InitWeightGate { .. } | IpcRequest::EvaluateWeightProposal { .. }
                );
                if is_weight_route && raw_line.len() > MAX_WEIGHT_PAYLOAD_BYTES {
                    IpcResponse::Error {
                        message: format!(
                            "Carga útil de pesos excede o limite máximo permitido ({MAX_WEIGHT_PAYLOAD_BYTES} bytes)."
                        ),
                    }
                } else {
                    dispatch_request_with_health(
                        &engine,
                        Some(&health_ctx),
                        job_protocol_engine.as_ref(),
                        req,
                    )
                    .await
                }
            }
            Err(err) => IpcResponse::Error {
                message: format!("Requisição IPC malformada: {err}"),
            },
        };

        let encoded = encode_ipc_response(&response);
        writer.write_all(encoded.as_bytes()).await?;
        writer.write_all(b"\n").await?;
        writer.flush().await?;
    }

    Ok(())
}

/// Async Rust IPC client for talking to the local governance sidecar over Unix domain socket.
#[derive(Clone, Debug)]
pub struct SidecarIpcClient {
    socket_path: PathBuf,
}

impl SidecarIpcClient {
    pub fn new<P: AsRef<Path>>(socket_path: P) -> Self {
        Self {
            socket_path: socket_path.as_ref().to_path_buf(),
        }
    }

    pub async fn send(&self, request: &IpcRequest) -> std::io::Result<IpcResponse> {
        self.send_with_timeout(request, DEFAULT_IPC_CLIENT_TIMEOUT)
            .await
    }

    /// Envia uma requisição IPC com tempo limite explícito para conexão, escrita e leitura da resposta.
    pub async fn send_with_timeout(
        &self,
        request: &IpcRequest,
        timeout: Duration,
    ) -> std::io::Result<IpcResponse> {
        let encoded = serde_json::to_string(request)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

        tokio::time::timeout(timeout, async {
            let stream = UnixStream::connect(&self.socket_path).await?;
            let (reader, mut writer) = stream.into_split();
            writer.write_all(encoded.as_bytes()).await?;
            writer.write_all(b"\n").await?;
            writer.flush().await?;

            let mut buf_reader = BufReader::new(reader);
            let mut raw_resp = Vec::new();
            let n = (&mut buf_reader)
                .take((MAX_IPC_FRAME_BYTES + 1) as u64)
                .read_until(b'\n', &mut raw_resp)
                .await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "Sidecar encerrou a conexão sem resposta",
                ));
            }
            if raw_resp.len() > MAX_IPC_FRAME_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "Resposta IPC excede o limite máximo permitido ({MAX_IPC_FRAME_BYTES} bytes)"
                    ),
                ));
            }

            let response_line = std::str::from_utf8(&raw_resp).map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("Resposta IPC UTF-8 inválida: {e}"),
                )
            })?;

            arkhe_core::from_strict_json_slice(response_line.trim().as_bytes())
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
        })
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!(
                    "Tempo limite excedido ({timeout:?}) na comunicação IPC com o governance-sidecar"
                ),
            )
        })?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::net::UnixListener;

    static TEST_SOCKET_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_test_socket_path(label: &str) -> PathBuf {
        let seq = TEST_SOCKET_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "governance-sidecar-ipc-{label}-{}-{seq}.sock",
            std::process::id()
        ))
    }

    #[tokio::test]
    async fn test_ipc_rejects_unknown_fields_and_client_bounds_oversized_response() {
        // 1. Rejeita campos desconhecidos em IpcRequest.
        let req_struct_unknown = r#"{"type":"get_audit_ledger","limit":10,"shadow_admin":true}"#;
        assert!(
            serde_json::from_str::<IpcRequest>(req_struct_unknown).is_err(),
            "IpcRequest deve rejeitar campos desconhecidos"
        );

        let req_rollback_unknown = r#"{"type":"record_rollback","runtime_id":"r","checkpoint_id":"cp","checkpoint_digest":"00","reason":"test","unexpected":"campo"}"#;
        assert!(
            serde_json::from_str::<IpcRequest>(req_rollback_unknown).is_err(),
            "IpcRequest::RecordRollback com campos extras deve ser rejeitado"
        );

        let req_gate_unknown =
            r#"{"type":"get_weight_gate_state","gate_id":"default","unexpected_field":true}"#;
        assert!(
            serde_json::from_str::<IpcRequest>(req_gate_unknown).is_err(),
            "IpcRequest deve rejeitar campos desconhecidos em get_weight_gate_state"
        );

        let req_job_token_unknown = r#"{"type":"issue_job_call_token","job_id":"job-1","nonce":"n-1","shadow_bypass":true}"#;
        assert!(
            serde_json::from_str::<IpcRequest>(req_job_token_unknown).is_err(),
            "IpcRequest::IssueJobCallToken deve rejeitar campos desconhecidos"
        );

        let req_job_halt_unknown =
            r#"{"type":"request_job_halt","job_id":"job-1","reason":"stop","extra":1}"#;
        assert!(
            serde_json::from_str::<IpcRequest>(req_job_halt_unknown).is_err(),
            "IpcRequest::RequestJobHalt deve rejeitar campos desconhecidos"
        );

        // 2. Rejeita campos desconhecidos em IpcResponse.
        let resp_unknown = r#"{"status":"error","message":"falha","injected_field":123}"#;
        assert!(
            serde_json::from_str::<IpcResponse>(resp_unknown).is_err(),
            "IpcResponse deve rejeitar campos desconhecidos"
        );

        // 3. Cliente limita leitura da resposta a MAX_IPC_FRAME_BYTES e falha fechado com InvalidData.
        let socket_path = unique_test_socket_path("oversized");
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path).expect("falha ao vincular socket de teste");

        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("falha ao aceitar conexão");
            let (reader, mut writer) = stream.into_split();
            let mut buf_reader = BufReader::new(reader);
            let mut req_line = String::new();
            let _ = buf_reader.read_line(&mut req_line).await;

            let oversized_msg = "a".repeat(MAX_IPC_FRAME_BYTES + 1024);
            let payload = format!(r#"{{"status":"error","message":"{oversized_msg}"}}"#);
            let _ = writer.write_all(payload.as_bytes()).await;
            let _ = writer.write_all(b"\n").await;
            let _ = writer.flush().await;
        });

        let client = SidecarIpcClient::new(&socket_path);
        let err = client
            .send_with_timeout(&IpcRequest::Health, Duration::from_secs(5))
            .await
            .expect_err("cliente IPC deve rejeitar resposta acima de MAX_IPC_FRAME_BYTES");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

        let _ = server_task.await;
        let _ = std::fs::remove_file(&socket_path);
    }

    #[tokio::test]
    async fn test_ipc_client_times_out_on_stalled_server() {
        let socket_path = unique_test_socket_path("timeout");
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path).expect("falha ao vincular socket de teste");

        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.expect("falha ao aceitar conexão");
            let _ = release_rx.await;
        });

        let client = SidecarIpcClient::new(&socket_path);
        let err = client
            .send_with_timeout(&IpcRequest::Health, Duration::from_millis(80))
            .await
            .expect_err("cliente IPC deve falhar por timeout quando o servidor trava");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);

        let _ = release_tx.send(());
        let _ = server_task.await;
        let _ = std::fs::remove_file(&socket_path);
    }

    #[test]
    fn test_ipc_fallback_json_is_valid_error_response() {
        let parsed: IpcResponse = serde_json::from_str(IPC_SERIALIZATION_FALLBACK_JSON)
            .expect("fallback estático deve ser JSON válido de IpcResponse::Error");
        assert!(matches!(parsed, IpcResponse::Error { .. }));

        let encoded = encode_ipc_response(&IpcResponse::Error {
            message: "erro de teste".to_string(),
        });
        let roundtrip: IpcResponse = serde_json::from_str(&encoded)
            .expect("encode_ipc_response deve gerar JSON válido para IpcResponse::Error");
        assert!(matches!(roundtrip, IpcResponse::Error { .. }));
    }

    #[tokio::test]
    async fn test_ipc_rejects_duplicate_json_keys() {
        use crate::GovernanceConfig;
        use arkhe_openclaw::GatewayTrustPolicy;
        use ed25519_dalek::SigningKey;
        use rand::rngs::OsRng;
        use std::collections::HashMap;

        let mut rng = OsRng;
        let sidecar_signing_key = SigningKey::generate(&mut rng);
        let validator_key = SigningKey::generate(&mut rng);
        let operator_key = SigningKey::generate(&mut rng);

        let mut validators = HashMap::new();
        validators.insert("validator_0".to_string(), validator_key.verifying_key());
        let mut human_operators = HashMap::new();
        human_operators.insert("operator_0".to_string(), operator_key.verifying_key());

        let engine = GovernanceEngine::new(GovernanceConfig {
            sidecar_signing_key,
            validators,
            byzantine_nodes: 0,
            human_operators,
            human_quorum_threshold: 1,
            lease_ttl_secs: 60,
            ledger_path: None,
            replay_journal_path: None,
            trusted_telemetry_pubkeys: vec![validator_key.verifying_key().to_bytes()],
            policy_manifest: None,
            gateway_policy: GatewayTrustPolicy::default(),
            allowed_weights_dir: None,
        })
        .expect("construir GovernanceEngine de teste");
        let health_ctx = HealthProbeContext::from_engine(&engine);
        let shared_engine = Arc::new(RwLock::new(engine));

        let socket_path = unique_test_socket_path("dup-keys");
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path).expect("vincular socket UDS de teste");

        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("aceitar conexão UDS");
            handle_connection(stream, shared_engine, None, health_ctx).await
        });

        let stream = UnixStream::connect(&socket_path)
            .await
            .expect("conectar ao socket UDS de teste");
        let (reader, mut writer) = stream.into_split();
        let dup_request = r#"{"type":"get_audit_ledger","limit":1,"limit":100}"#;
        writer
            .write_all(dup_request.as_bytes())
            .await
            .expect("escrever requisição com chave duplicada");
        writer.write_all(b"\n").await.unwrap();
        writer.flush().await.unwrap();
        drop(writer);

        let mut buf_reader = BufReader::new(reader);
        let mut resp_line = String::new();
        buf_reader
            .read_line(&mut resp_line)
            .await
            .expect("ler resposta IPC");
        let resp: IpcResponse = arkhe_core::from_strict_json_slice(resp_line.trim().as_bytes())
            .expect("resposta IPC de erro deve ser JSON estrito válido");
        assert!(
            matches!(
                resp,
                IpcResponse::Error { ref message }
                    if message.contains("Requisição IPC malformada")
                        && message.contains("chave JSON duplicada")
            ),
            "handle_connection deve rejeitar IpcRequest com chave JSON duplicada, obtido: {resp:?}"
        );

        let _ = server_task.await;
        let _ = std::fs::remove_file(&socket_path);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sidecar_server_enforces_socket_mode_peer_cred_concurrency_and_read_timeout() {
        use crate::GovernanceConfig;
        use arkhe_openclaw::GatewayTrustPolicy;
        use ed25519_dalek::SigningKey;
        use rand::rngs::OsRng;
        use std::collections::HashMap;
        use std::os::unix::fs::PermissionsExt;

        let make_engine = || {
            let mut rng = OsRng;
            let sidecar_signing_key = SigningKey::generate(&mut rng);
            let validator_key = SigningKey::generate(&mut rng);
            let operator_key = SigningKey::generate(&mut rng);

            let mut validators = HashMap::new();
            validators.insert("validator_0".to_string(), validator_key.verifying_key());
            let mut human_operators = HashMap::new();
            human_operators.insert("operator_0".to_string(), operator_key.verifying_key());

            GovernanceEngine::new(GovernanceConfig {
                sidecar_signing_key,
                validators,
                byzantine_nodes: 0,
                human_operators,
                human_quorum_threshold: 1,
                lease_ttl_secs: 60,
                ledger_path: None,
                replay_journal_path: None,
                trusted_telemetry_pubkeys: vec![validator_key.verifying_key().to_bytes()],
                policy_manifest: None,
                gateway_policy: GatewayTrustPolicy::default(),
                allowed_weights_dir: None,
            })
            .expect("construir GovernanceEngine de teste")
        };

        // 1. Verifica modo de socket 0o600 imediatamente após SidecarServer::bind e
        //    rejeição fail-closed quando allowed_peer_uids não contém o UID do cliente.
        let denied_socket = unique_test_socket_path("hardening-denied-uid");
        let _ = std::fs::remove_file(&denied_socket);
        let unauthorized_uid = arkhe_safety_transport::current_effective_uid().wrapping_add(1);
        let denied_server = SidecarServer::bind(&denied_socket, make_engine())
            .expect("vincular SidecarServer para teste de SO_PEERCRED")
            .with_ipc_limits(SidecarIpcLimits {
                allowed_peer_uids: vec![unauthorized_uid],
                ..SidecarIpcLimits::default()
            });

        let mode = std::fs::metadata(&denied_socket)
            .expect("ler metadados do socket Unix")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "SidecarServer::bind deve aplicar permissão 0o600 ao socket Unix"
        );

        let (denied_shutdown_tx, denied_shutdown_rx) = tokio::sync::oneshot::channel();
        let denied_task =
            tokio::spawn(async move { denied_server.serve(denied_shutdown_rx).await });

        let denied_client = SidecarIpcClient::new(&denied_socket);
        let denied_res = denied_client
            .send_with_timeout(&IpcRequest::Health, Duration::from_secs(2))
            .await;
        match denied_res {
            Ok(IpcResponse::Error { message }) => {
                assert!(
                    message.contains("Acesso IPC negado"),
                    "mensagem de rejeição SO_PEERCRED inesperada: {message}"
                );
            }
            Err(_) => {
                // Encerramento imediato antes da leitura do cliente também confirma rejeição fail-closed.
            }
            Ok(other) => {
                panic!("cliente com UID não autorizado não pode receber resposta válida: {other:?}")
            }
        }

        let _ = denied_shutdown_tx.send(());
        let _ = denied_task.await;
        let _ = std::fs::remove_file(&denied_socket);

        // 2. Verifica semáforo de concorrência (max_concurrent_connections = 2) e
        //    encerramento determinístico de cliente lento após read_timeout.
        let limits_socket = unique_test_socket_path("hardening-limits");
        let _ = std::fs::remove_file(&limits_socket);
        let read_timeout = Duration::from_millis(150);
        let limits_server = SidecarServer::bind(&limits_socket, make_engine())
            .expect("vincular SidecarServer para teste de concorrência e timeout")
            .with_ipc_limits(SidecarIpcLimits {
                max_concurrent_connections: 2,
                read_timeout,
                ..SidecarIpcLimits::default()
            });

        let (limits_shutdown_tx, limits_shutdown_rx) = tokio::sync::oneshot::channel();
        let limits_task =
            tokio::spawn(async move { limits_server.serve(limits_shutdown_rx).await });

        // Ocupa as 2 permissões do semáforo de forma determinística realizando um Health
        // inicial em cada conexão persistente antes de deixá-las ociosas.
        let mut idle_streams = Vec::new();
        for _ in 0..2 {
            let stream = UnixStream::connect(&limits_socket)
                .await
                .expect("conectar cliente persistente");
            let (reader, mut writer) = stream.into_split();
            let health_json =
                serde_json::to_string(&IpcRequest::Health).expect("serializar Health");
            writer
                .write_all(health_json.as_bytes())
                .await
                .expect("enviar Health");
            writer
                .write_all(b"\n")
                .await
                .expect("enviar quebra de linha");
            writer.flush().await.expect("flush Health");

            let mut buf_reader = BufReader::new(reader);
            let mut resp_line = String::new();
            let n = buf_reader
                .read_line(&mut resp_line)
                .await
                .expect("ler resposta Health");
            assert!(n > 0, "conexão autorizada deve receber resposta Health");
            let resp: IpcResponse = arkhe_core::from_strict_json_slice(resp_line.trim().as_bytes())
                .expect("decodificar resposta Health");
            assert!(matches!(resp, IpcResponse::Health { .. }));
            idle_streams.push((buf_reader, writer));
        }

        // O (N+1)-ésimo cliente deve ser rejeitado imediatamente sem crescimento ilimitado de tarefas.
        let overflow_client = SidecarIpcClient::new(&limits_socket);
        let overflow_res = overflow_client
            .send_with_timeout(&IpcRequest::Health, Duration::from_secs(2))
            .await;
        match overflow_res {
            Ok(IpcResponse::Error { message }) => {
                assert!(
                    message.contains("Limite máximo de conexões IPC concorrentes"),
                    "mensagem de saturação inesperada: {message}"
                );
            }
            Err(_) => {
                // Rejeição imediata com encerramento de socket também é válida.
            }
            Ok(other) => {
                panic!("(N+1)-ésimo cliente não pode ser atendido em saturação: {other:?}")
            }
        }

        // Libera as conexões ociosas e valida o encerramento determinístico por read_timeout.
        drop(idle_streams);

        let slow_stream = UnixStream::connect(&limits_socket)
            .await
            .expect("conectar cliente lento");
        let (mut slow_reader, mut slow_writer) = slow_stream.into_split();
        // Envia quadro parcial sem '\n' para manter handle_connection aguardando read_until.
        slow_writer
            .write_all(br#"{"type":"#)
            .await
            .expect("escrever quadro parcial");
        slow_writer.flush().await.expect("flush quadro parcial");

        let started = Instant::now();
        let mut probe_buf = [0u8; 64];
        let eof_read =
            tokio::time::timeout(Duration::from_secs(2), slow_reader.read(&mut probe_buf))
                .await
                .expect("servidor deve encerrar cliente lento antes de 2s")
                .expect("leitura no cliente lento deve retornar EOF limpo");
        let elapsed = started.elapsed();
        assert_eq!(
            eof_read, 0,
            "servidor deve encerrar a conexão (EOF) após expirar read_timeout"
        );
        assert!(
            elapsed >= read_timeout.saturating_sub(Duration::from_millis(20)),
            "conexão lenta encerrou cedo demais ({elapsed:?} < {read_timeout:?})"
        );

        // Após o encerramento do cliente lento, a permissão do semáforo deve ser liberada.
        let healthy_resp = overflow_client
            .send_with_timeout(&IpcRequest::Health, Duration::from_secs(2))
            .await
            .expect("cliente saudável deve ser atendido após liberação de permissão");
        assert!(matches!(healthy_resp, IpcResponse::Health { .. }));

        let _ = limits_shutdown_tx.send(());
        let _ = limits_task.await;
        let _ = std::fs::remove_file(&limits_socket);
    }

    #[cfg(feature = "risc0-prover")]
    #[tokio::test]
    async fn quorum_certificate_dispatches_bft_proof_when_configured() {
        use crate::quorum::{current_unix_timestamp, GovernanceConfig};
        use crate::zk_prover::{
            BftQuorumProofBackend, BftQuorumProofDispatcher, PreflightBackedRisc0BftBackend,
            RISC0_GROTH16_SELECTOR,
        };
        use arkhe_core::Digest32;
        use arkhe_crypto::{GatewayTrustPolicy, GatewayTrustRoot, MlDsa65KeyPair};
        use arkhe_openclaw::{ProposalScope, ValidatorSet};
        use ed25519_dalek::{SigningKey, VerifyingKey};
        use std::collections::HashMap;

        const REAL_RSI_FIXTURE: &str =
            include_str!("../../../tests/fixtures/rsi_step_delta_v3_3_sharp.json");
        const TRUSTED_RSI_PUBKEY_BYTES: [u8; 32] = [
            0x4f, 0x35, 0x5b, 0xdc, 0xb7, 0xcc, 0x0a, 0xf7, 0x28, 0xef, 0x3c, 0xce, 0xb9, 0x61,
            0x5d, 0x90, 0x68, 0x4b, 0xb5, 0xb2, 0xca, 0x5f, 0x85, 0x9a, 0xb0, 0xf0, 0xb7, 0x04,
            0x07, 0x58, 0x71, 0xaa,
        ];

        let sidecar_key = SigningKey::from_bytes(&[0x71u8; 32]);
        let mut validators: HashMap<String, VerifyingKey> = HashMap::new();
        let mut val_keys = Vec::new();
        for i in 0..4u8 {
            let sk = SigningKey::from_bytes(&[10 + i; 32]);
            let id = format!("val_{i}");
            validators.insert(id.clone(), sk.verifying_key());
            val_keys.push((id, sk));
        }
        let mut human_operators = HashMap::new();
        let op_key = SigningKey::from_bytes(&[0x88u8; 32]);
        human_operators.insert("human_op_0".to_string(), op_key.verifying_key());

        let gw_pqc = MlDsa65KeyPair::generate();
        let gw_ed = SigningKey::from_bytes(&[0x99u8; 32]);
        let gateway_policy = GatewayTrustPolicy::single(GatewayTrustRoot {
            gateway_id: "gw-bft-zk-test".to_string(),
            pqc_pubkey: gw_pqc.public.clone(),
            ed25519_pubkey: gw_ed.verifying_key().to_bytes(),
        });

        let validator_set = ValidatorSet::new(
            "arkhe-governance-sidecar",
            1,
            validators.iter().map(|(k, v)| (k.clone(), *v)),
            1,
        )
        .expect("validator set");

        let backend: Arc<dyn BftQuorumProofBackend> =
            Arc::new(PreflightBackedRisc0BftBackend::new(RISC0_GROTH16_SELECTOR));
        let dispatcher = Arc::new(
            BftQuorumProofDispatcher::new_with_capacity(backend, 31_337, [0x11u8; 20], 4)
                .expect("bft dispatcher"),
        );

        let engine = GovernanceEngine::new(GovernanceConfig {
            sidecar_signing_key: sidecar_key,
            validators,
            byzantine_nodes: 1,
            human_operators,
            human_quorum_threshold: 1,
            lease_ttl_secs: 120,
            ledger_path: None,
            replay_journal_path: None,
            trusted_telemetry_pubkeys: vec![TRUSTED_RSI_PUBKEY_BYTES],
            policy_manifest: None,
            gateway_policy,
            allowed_weights_dir: None,
        })
        .expect("governance engine");

        let socket_path = unique_test_socket_path("bft-zk-dispatch");
        let server = SidecarServer::bind_with_bft_proof_dispatcher(
            &socket_path,
            engine,
            Some(Arc::clone(&dispatcher)),
        )
        .expect("bind SidecarServer com BftQuorumProofDispatcher");

        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let server_task = tokio::spawn(async move { server.serve(shutdown_rx).await });

        let bundle: RsiEvidenceBundle =
            serde_json::from_str(REAL_RSI_FIXTURE).expect("parse RSI fixture");
        let bundle_digest =
            Digest32::from_hex(&bundle.final_accumulator_hash).expect("bundle digest");
        let proposal = SelfImprovementProposal::new(
            "governance-sidecar-zk-consumer".to_string(),
            "Proposta padrão para disparo de prova BFT zkVM".to_string(),
            "bafk2-zk-bft-consumer".to_string(),
            bundle_digest,
            current_unix_timestamp(),
            ProposalScope::Standard,
        );
        let bft_votes: Vec<BftVote> = val_keys[0..3]
            .iter()
            .map(|(vid, sk)| {
                BftVote::new_signed(
                    &validator_set,
                    vid.clone(),
                    proposal.proposal_id,
                    true,
                    1,
                    sk,
                )
                .expect("signed vote")
            })
            .collect();
        let cert = RsiAdmissionCertificate::issue(
            proposal.proposal_id,
            proposal.eval_verdict_hash,
            arkhe_core::hash_blake3(b"sidecar-delta-bundle"),
            arkhe_core::hash_blake3(b"sidecar-nostr-event"),
            proposal.scope,
            arkhe_core::hash_blake3(b"sidecar-weight-manifest"),
            current_unix_timestamp(),
            "gw-bft-zk-test".to_string(),
            &gw_pqc,
            &gw_ed,
        )
        .expect("admission cert");

        let client = SidecarIpcClient::new(&socket_path);
        let resp = client
            .send(&IpcRequest::SubmitProposal {
                protocol_version: IPC_PROTOCOL_VERSION,
                runtime_id: "runtime-zk-bft".to_string(),
                proposal,
                admission_certificates: vec![cert],
                round: 1,
                evidence_bundle: Some(bundle),
                bft_votes,
            })
            .await
            .expect("enviar SubmitProposal via IPC");
        assert!(
            matches!(resp, IpcResponse::ProposalEvaluated { .. }),
            "SubmitProposal com quórum BFT válido deve ser avaliado, obtido: {resp:?}"
        );

        // Falha imediatamente se o dispatcher voltar a ser descartado (`let _risc0_prover_dispatcher`).
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while dispatcher.metrics_snapshot().proved < 1 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "BftQuorumProofDispatcher não provou o QuorumCertificate a tempo: {:?}",
                dispatcher.metrics_snapshot()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let snap = dispatcher.metrics_snapshot();
        assert_eq!(snap.enqueued, 1);
        assert_eq!(snap.proved, 1);
        assert_eq!(snap.dropped_backpressure, 0);

        let _ = shutdown_tx.send(());
        let _ = server_task.await;
        let _ = std::fs::remove_file(&socket_path);
    }

    #[tokio::test]
    async fn sidecar_server_rejects_unauthorized_uid_and_slow_clients() {
        use crate::GovernanceConfig;
        use arkhe_openclaw::GatewayTrustPolicy;
        use arkhe_safety_transport::{current_effective_uid, DEFAULT_HARDENED_SOCKET_MODE};
        use ed25519_dalek::SigningKey;
        use rand::rngs::OsRng;
        use std::collections::HashMap;
        use std::os::unix::fs::PermissionsExt;

        let build_test_engine = || {
            let mut rng = OsRng;
            let sidecar_signing_key = SigningKey::generate(&mut rng);
            let validator_key = SigningKey::generate(&mut rng);
            let operator_key = SigningKey::generate(&mut rng);

            let mut validators = HashMap::new();
            validators.insert("validator_0".to_string(), validator_key.verifying_key());
            let mut human_operators = HashMap::new();
            human_operators.insert("operator_0".to_string(), operator_key.verifying_key());

            GovernanceEngine::new(GovernanceConfig {
                sidecar_signing_key,
                validators,
                byzantine_nodes: 0,
                human_operators,
                human_quorum_threshold: 1,
                lease_ttl_secs: 60,
                ledger_path: None,
                replay_journal_path: None,
                trusted_telemetry_pubkeys: vec![validator_key.verifying_key().to_bytes()],
                policy_manifest: None,
                gateway_policy: GatewayTrustPolicy::default(),
                allowed_weights_dir: None,
            })
            .expect("construir GovernanceEngine de teste")
        };

        let my_uid = current_effective_uid();
        let unauthorized_uid = if my_uid == u32::MAX {
            my_uid - 1
        } else {
            my_uid + 1
        };

        // 1. SidecarServer com allowed_peer_uids distinto deve impor 0o600 e rejeitar
        //    SidecarIpcClient do processo atual via SO_PEERCRED (fail-closed).
        let unauth_socket = unique_test_socket_path("unauth-uid");
        let unauth_server = SidecarServer::bind_with_listener_config(
            &unauth_socket,
            build_test_engine(),
            HardenedUnixListenerConfig {
                socket_mode: DEFAULT_HARDENED_SOCKET_MODE,
                allowed_peer_uids: vec![unauthorized_uid],
                max_concurrent_connections: 4,
                read_timeout: Duration::from_millis(150),
                ..HardenedUnixListenerConfig::default()
            },
        )
        .expect("vincular SidecarServer endurecido para teste de UID");

        let unauth_mode = std::fs::metadata(&unauth_socket)
            .expect("ler metadados do socket SidecarServer")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            unauth_mode, 0o600,
            "socket do SidecarServer deve impor permissão estrita 0o600"
        );

        let (unauth_tx, unauth_rx) = tokio::sync::oneshot::channel();
        let unauth_task = tokio::spawn(async move { unauth_server.serve(unauth_rx).await });

        let unauth_client = SidecarIpcClient::new(&unauth_socket);
        let unauth_err = unauth_client
            .send_with_timeout(&IpcRequest::Health, Duration::from_secs(2))
            .await
            .expect_err(
                "SidecarServer deve rejeitar cliente com UID não autorizado via SO_PEERCRED",
            );
        assert!(
            matches!(
                unauth_err.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionReset
            ),
            "esperado encerramento imediato da conexão não autorizada, obtido: {unauth_err:?}"
        );

        let _ = unauth_tx.send(());
        let _ = unauth_task.await;

        // 2. SidecarServer com max_concurrent_connections = 1 e read_timeout curto deve:
        //    - rejeitar excedente enquanto o cliente lento ocupa o semáforo;
        //    - encerrar o cliente lento após read_timeout liberando o slot;
        //    - voltar a atender SidecarIpcClient legítimo após o despejo.
        let slow_socket = unique_test_socket_path("slow-clients");
        let slow_server = SidecarServer::bind_with_listener_config(
            &slow_socket,
            build_test_engine(),
            HardenedUnixListenerConfig {
                socket_mode: DEFAULT_HARDENED_SOCKET_MODE,
                allowed_peer_uids: vec![my_uid],
                max_concurrent_connections: 1,
                read_timeout: Duration::from_millis(120),
                ..HardenedUnixListenerConfig::default()
            },
        )
        .expect("vincular SidecarServer endurecido para teste de cliente lento");

        let slow_mode = std::fs::metadata(&slow_socket)
            .expect("ler metadados do socket SidecarServer")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            slow_mode, 0o600,
            "socket do SidecarServer deve impor permissão estrita 0o600"
        );

        let (slow_tx, slow_rx) = tokio::sync::oneshot::channel();
        let slow_task = tokio::spawn(async move { slow_server.serve(slow_rx).await });

        let mut stalled_client = UnixStream::connect(&slow_socket)
            .await
            .expect("conectar cliente lento ao SidecarServer");
        stalled_client
            .write_all(br#"{"type":"health""#)
            .await
            .expect("enviar quadro incompleto sem delimitador de linha");
        tokio::time::sleep(Duration::from_millis(25)).await;

        // Enquanto o cliente lento segura o único permit do semáforo, outro SidecarIpcClient é rejeitado.
        let sidecar_client = SidecarIpcClient::new(&slow_socket);
        let overflow_err = sidecar_client
            .send_with_timeout(&IpcRequest::Health, Duration::from_secs(1))
            .await
            .expect_err(
                "SidecarServer deve rejeitar conexão excedente acima de max_concurrent_connections",
            );
        assert!(
            matches!(
                overflow_err.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionReset
            ),
            "esperado encerramento fail-closed por saturação do semáforo, obtido: {overflow_err:?}"
        );

        // O servidor deve encerrar o cliente lento após read_timeout (EOF ou ConnectionReset).
        let mut drained = Vec::new();
        let slow_res = tokio::time::timeout(
            Duration::from_secs(2),
            stalled_client.read_to_end(&mut drained),
        )
        .await
        .expect("cliente lento deve ser encerrado pelo read_timeout do SidecarServer");
        assert!(
            matches!(slow_res, Ok(0))
                || matches!(
                    slow_res.as_ref().err().map(std::io::Error::kind),
                    Some(std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe)
                ),
            "cliente lento deve ser encerrado por timeout, obtido: {slow_res:?}"
        );
        assert!(
            drained.is_empty(),
            "cliente lento despejado por timeout não deve receber resposta válida"
        );

        // Após a liberação do semáforo, SidecarIpcClient legítimo deve ser atendido com sucesso.
        let health_resp = sidecar_client
            .send_with_timeout(&IpcRequest::Health, Duration::from_secs(2))
            .await
            .expect("SidecarIpcClient deve obter resposta após liberação do cliente lento");
        assert!(
            matches!(health_resp, IpcResponse::Health { .. }),
            "esperado IpcResponse::Health, obtido: {health_resp:?}"
        );

        let _ = slow_tx.send(());
        let _ = slow_task.await;
    }
}
