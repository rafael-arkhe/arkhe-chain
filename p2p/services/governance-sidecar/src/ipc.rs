use crate::constitutional::ConstitutionalUpdatePackage;
use crate::gate::{MetacognitiveProfile, VerificationOutcome};
use crate::lease::GateDecisionLease;
use crate::ledger::AuditLedgerEntry;
use crate::policy::AuthorityPolicyManifest;
use crate::promotion::{PromotionMetrics, PromotionRequest};
use crate::quorum::{
    GovernanceEngine, ProposalEvaluationResult, WeightGateEvaluationResult,
    WeightGateStateSnapshot, DEFAULT_WEIGHT_GATE_ID,
};
use crate::receipt::EvaluationReceipt;
use arkhe_ann_spec::RsiEvidenceBundle;
use arkhe_crypto::RsiAdmissionCertificate;
use arkhe_metacognition::{
    GatePolicy as WeightGatePolicy, GateProposal as WeightGateProposal, WeightPayload,
};
use arkhe_openclaw::{
    BftVote, GovernanceExecutionPermit, HumanQuorumAttestation, SelfImprovementProposal,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Mutex;

/// Maximum single IPC NDJSON frame size (4 MiB).
pub const MAX_IPC_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Limite máximo estrito (1 MiB) para quadros IPC de propostas de atualização de pesos.
pub const MAX_WEIGHT_PAYLOAD_BYTES: usize = 1024 * 1024;

/// Versão atual do protocolo IPC do governance-sidecar.
pub const IPC_PROTOCOL_VERSION: u16 = 2;

fn default_ipc_protocol_version() -> u16 {
    IPC_PROTOCOL_VERSION
}

fn default_weight_gate_id() -> String {
    DEFAULT_WEIGHT_GATE_ID.to_string()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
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
    GetAuditLedger,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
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
    Error {
        message: String,
    },
}

/// Processes a single `IpcRequest` against the shared `GovernanceEngine`.
pub async fn dispatch_request(
    engine: &Arc<Mutex<GovernanceEngine>>,
    request: IpcRequest,
) -> IpcResponse {
    let start = Instant::now();
    let op = match &request {
        IpcRequest::Health => "health",
        IpcRequest::EvaluateGate { .. } => "evaluate_gate",
        IpcRequest::RecordRollback { .. } => "record_rollback",
        IpcRequest::SubmitProposal { .. } => "submit_proposal",
        IpcRequest::SubmitHumanQuorumSignatures { .. } => "submit_human_quorum_signatures",
        IpcRequest::InitWeightGate { .. } => "init_weight_gate",
        IpcRequest::EvaluateWeightProposal { .. } => "evaluate_weight_proposal",
        IpcRequest::GetWeightGateState { .. } => "get_weight_gate_state",
        IpcRequest::GetAuditLedger => "get_audit_ledger",
    };
    let response = dispatch_request_inner(engine, request).await;
    let status = if matches!(response, IpcResponse::Error { .. }) {
        "error"
    } else {
        "ok"
    };
    let _ = arkhe_observability::prometheus_handle();
    metrics::counter!(
        "arkhe_governance_sidecar_requests_total",
        "service" => "governance-sidecar",
        "op" => op,
        "status" => status,
    )
    .increment(1);
    arkhe_observability::record_rpc_request("governance-sidecar", op, status, start.elapsed());
    response
}

async fn dispatch_request_inner(
    engine: &Arc<Mutex<GovernanceEngine>>,
    request: IpcRequest,
) -> IpcResponse {
    let mut guard = engine.lock().await;
    match request {
        IpcRequest::Health => {
            let (ledger_len, ledger_head_hash) = {
                let ledger = guard.ledger();
                if let Err(err) = ledger.verify_chain() {
                    return IpcResponse::Error {
                        message: format!("cadeia do ledger de auditoria íntegra falhou: {err}"),
                    };
                }
                (ledger.len(), ledger.head_hash().to_hex())
            };
            let mut components = BTreeMap::new();
            components.insert(
                "audit_ledger".to_string(),
                arkhe_health::ComponentStatus::Ready,
            );
            IpcResponse::Health {
                sidecar_pubkey_hex: guard.sidecar_pubkey_hex(),
                validator_count: guard.validator_count(),
                human_operator_count: guard.human_operator_count(),
                human_quorum_threshold: guard.human_quorum_threshold(),
                ledger_len,
                ledger_head_hash,
                ready: true,
                components,
            }
        }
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
                Err(err) => IpcResponse::Error {
                    message: err.to_string(),
                },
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
                Err(err) => IpcResponse::Error {
                    message: err.to_string(),
                },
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
            Err(err) => IpcResponse::Error {
                message: err.to_string(),
            },
        },
        IpcRequest::SubmitHumanQuorumSignatures {
            runtime_id,
            proposal_id,
            attestations,
        } => match guard.submit_human_quorum_signatures(&runtime_id, &proposal_id, attestations) {
            Ok(result) => IpcResponse::ProposalEvaluated { result },
            Err(err) => IpcResponse::Error {
                message: err.to_string(),
            },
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
            Err(err) => IpcResponse::Error {
                message: err.to_string(),
            },
        },
        IpcRequest::EvaluatePromotion { request } => match guard.evaluate_promotion(*request) {
            Ok((lease, metrics)) => IpcResponse::PromotionEvaluated { lease, metrics },
            Err(err) => IpcResponse::Error {
                message: err.to_string(),
            },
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
            Err(err) => IpcResponse::Error {
                message: err.to_string(),
            },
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
            Err(err) => IpcResponse::Error {
                message: err.to_string(),
            },
        },
        IpcRequest::GetPolicyManifest => IpcResponse::PolicyManifest {
            sidecar_pubkey_hex: guard.sidecar_pubkey_hex(),
            policy_digest: guard.policy_manifest().digest_hex(),
            manifest: guard.policy_manifest().clone(),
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
            Err(err) => IpcResponse::Error {
                message: err.to_string(),
            },
        },
        IpcRequest::EvaluateWeightProposal {
            runtime_id,
            gate_id,
            proposal,
        } => match guard.evaluate_weight_proposal(&runtime_id, &gate_id, &proposal) {
            Ok(result) => IpcResponse::WeightGateDecision { result },
            Err(err) => IpcResponse::Error {
                message: err.to_string(),
            },
        },
        IpcRequest::GetWeightGateState { gate_id } => match guard.weight_gate_state(&gate_id) {
            Ok(state) => IpcResponse::WeightGateState { state },
            Err(err) => IpcResponse::Error {
                message: err.to_string(),
            },
        },
        IpcRequest::GetAuditLedger => {
            let ledger = guard.ledger();
            let chain_valid = ledger.verify_chain().is_ok();
            IpcResponse::AuditLedger {
                chain_valid,
                head_hash: ledger.head_hash().to_hex(),
                entries: ledger.entries().to_vec(),
            }
        }
    }
}

/// Unix domain socket IPC server for the governance sidecar.
pub struct SidecarServer {
    socket_path: PathBuf,
    listener: UnixListener,
    engine: Arc<Mutex<GovernanceEngine>>,
}

impl SidecarServer {
    /// Binds a Unix domain socket at `socket_path` (removing any stale socket file first).
    pub fn bind<P: AsRef<Path>>(socket_path: P, engine: GovernanceEngine) -> std::io::Result<Self> {
        let socket_path = socket_path.as_ref().to_path_buf();
        if let Some(parent) = socket_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        if socket_path.exists() {
            let _ = std::fs::remove_file(&socket_path);
        }
        let listener = UnixListener::bind(&socket_path)?;
        Ok(Self {
            socket_path,
            listener,
            engine: Arc::new(Mutex::new(engine)),
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn engine(&self) -> Arc<Mutex<GovernanceEngine>> {
        Arc::clone(&self.engine)
    }

    /// Runs the accept loop until cancelled.
    pub async fn serve(self) -> std::io::Result<()> {
        loop {
            let (stream, _) = self.listener.accept().await?;
            let engine = Arc::clone(&self.engine);
            tokio::spawn(async move {
                let _ = handle_connection(stream, engine).await;
            });
        }
    }
}

async fn handle_connection(
    stream: UnixStream,
    engine: Arc<Mutex<GovernanceEngine>>,
) -> std::io::Result<()> {
    let (reader, mut writer) = stream.into_split();
    let mut buf_reader = BufReader::new(reader);
    let mut raw_line = Vec::new();

    loop {
        raw_line.clear();
        let n = (&mut buf_reader)
            .take((MAX_IPC_FRAME_BYTES + 1) as u64)
            .read_until(b'\n', &mut raw_line)
            .await?;
        if n == 0 {
            break;
        }
        if raw_line.len() > MAX_IPC_FRAME_BYTES {
            let err_resp = IpcResponse::Error {
                message: "Quadro IPC excede o limite máximo permitido.".to_string(),
            };
            let encoded = serde_json::to_string(&err_resp).unwrap_or_default();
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
                let encoded = serde_json::to_string(&err_resp).unwrap_or_default();
                writer.write_all(encoded.as_bytes()).await?;
                writer.write_all(b"\n").await?;
                writer.flush().await?;
                continue;
            }
        };

        let response = match serde_json::from_str::<IpcRequest>(line) {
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
                    dispatch_request(&engine, req).await
                }
            }
            Err(err) => IpcResponse::Error {
                message: format!("Requisição IPC malformada: {err}"),
            },
        };

        let encoded = serde_json::to_string(&response)
            .unwrap_or_else(|e| format!("{{\"status\":\"error\",\"message\":\"{e}\"}}"));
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
        let stream = UnixStream::connect(&self.socket_path).await?;
        let (reader, mut writer) = stream.into_split();
        let encoded = serde_json::to_string(request)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        writer.write_all(encoded.as_bytes()).await?;
        writer.write_all(b"\n").await?;
        writer.flush().await?;

        let mut buf_reader = BufReader::new(reader);
        let mut response_line = String::new();
        let n = buf_reader.read_line(&mut response_line).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "Sidecar encerrou a conexão sem resposta",
            ));
        }

        serde_json::from_str(response_line.trim())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quorum::GovernanceConfig;
    use ed25519_dalek::SigningKey;
    use std::collections::HashMap;

    #[tokio::test]
    async fn test_governance_sidecar_records_canonical_prometheus_metrics() {
        let sidecar_key = SigningKey::from_bytes(&[7u8; 32]);
        let human_key = SigningKey::from_bytes(&[9u8; 32]);
        let mut validators = HashMap::new();
        validators.insert("val-1".to_string(), sidecar_key.verifying_key());
        let mut human_operators = HashMap::new();
        human_operators.insert("op-1".to_string(), human_key.verifying_key());

        let engine = Arc::new(Mutex::new(
            GovernanceEngine::new(GovernanceConfig {
                sidecar_signing_key: sidecar_key,
                validators,
                byzantine_nodes: 0,
                human_operators,
                human_quorum_threshold: 1,
                lease_ttl_secs: 60,
                ledger_path: None,
                replay_journal_path: None,
                trusted_telemetry_pubkeys: vec![[0xAAu8; 32]],
                gateway_policy: arkhe_crypto::GatewayTrustPolicy::default(),
            })
            .expect("governance engine"),
        ));

        let resp = dispatch_request(&engine, IpcRequest::Health).await;
        assert!(matches!(resp, IpcResponse::Health { ready: true, .. }));

        let rendered = arkhe_observability::prometheus_handle().render();
        assert!(
            rendered.contains("arkhe_governance_sidecar_requests_total")
                && rendered.contains("op=\"health\""),
            "deve expor arkhe_governance_sidecar_requests_total:\n{rendered}"
        );
        assert!(
            rendered.contains("rpc_server_duration_seconds_bucket")
                && rendered.contains("le=\"0.25\""),
            "deve expor rpc_server_duration_seconds com bucket 0.25s:\n{rendered}"
        );
        assert!(
            rendered.contains("rpc_requests_total")
                && rendered.contains("service=\"governance-sidecar\""),
            "deve expor rpc_requests_total com label service=\"governance-sidecar\":\n{rendered}"
        );
    }
}
