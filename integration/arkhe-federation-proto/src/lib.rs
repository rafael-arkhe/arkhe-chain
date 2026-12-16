//! Contrato canônico Protobuf e gRPC (`arkhe.federation.v1`) entre as cinco camadas:
//! `WorkIntent`, `CognitiveProposal`, `FormalVerdict`, `EvidenceEnvelope` e `ExecutionReceipt`.
//!
//! Todos os envelopes são protegidos por digests canônicos BLAKE3 com separação
//! de domínio e assinaturas Ed25519 verificadas em modo fail-closed, sobre canais mTLS
//! com validação explícita de identidade do par.

#![deny(unsafe_code)]

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::time::Duration;
use thiserror::Error;
use tonic::transport::{
    Certificate, Channel, ClientTlsConfig, Endpoint, Identity, ServerTlsConfig,
};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};

/// Versão canônica do protocolo de federação entre as cinco camadas.
pub const PROTOCOL_VERSION: &str = "arkhe.federation.v1";

/// Timeout padrão fail-closed para conexões e chamadas RPC entre camadas.
pub const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(5);

/// Domínio BLAKE3 canônico para `WorkIntent`.
pub const DOMAIN_WORK_INTENT: &[u8] = b"AKG:FEDERATION:WORKINTENT:v1\0";
/// Domínio BLAKE3 canônico para `CognitiveProposal`.
pub const DOMAIN_COGNITIVE_PROPOSAL: &[u8] = b"AKG:FEDERATION:PROPOSAL:v1\0";
/// Domínio BLAKE3 canônico para `FormalVerdict`.
pub const DOMAIN_FORMAL_VERDICT: &[u8] = b"AKG:FEDERATION:VERDICT:v1\0";
/// Domínio BLAKE3 canônico para `EvidenceEnvelope`.
pub const DOMAIN_EVIDENCE_ENVELOPE: &[u8] = b"AKG:FEDERATION:EVIDENCE:v1\0";
/// Domínio BLAKE3 canônico para `ExecutionReceipt`.
pub const DOMAIN_EXECUTION_RECEIPT: &[u8] = b"AKG:FEDERATION:RECEIPT:v1\0";
/// Domínio BLAKE3 canônico para `AnchorReceiptResponse`.
pub const DOMAIN_ANCHOR_RESPONSE: &[u8] = b"AKG:FEDERATION:ANCHOR:v1\0";
/// Domínio BLAKE3 canônico para `SignedHostTelemetryBundle`.
pub const DOMAIN_HOST_TELEMETRY: &[u8] = b"AKG:FEDERATION:HOST-TELEMETRY:v1\0";

pub use ed25519_dalek;
pub use tonic;

/// Stubs gerados pelo `tonic-build` a partir de `proto/arkhe/federation/v1/federation.proto`.
#[allow(missing_docs, clippy::result_large_err)]
pub mod pb {
    tonic::include_proto!("arkhe.federation.v1");
}

pub use pb::{
    cognition_service_client::CognitionServiceClient,
    cognition_service_server::{CognitionService, CognitionServiceServer},
    evidence_anchor_service_client::EvidenceAnchorServiceClient,
    evidence_anchor_service_server::{EvidenceAnchorService, EvidenceAnchorServiceServer},
    evidence_query_service_client::EvidenceQueryServiceClient,
    evidence_query_service_server::{EvidenceQueryService, EvidenceQueryServiceServer},
    formal_verification_service_client::FormalVerificationServiceClient,
    formal_verification_service_server::{
        FormalVerificationService, FormalVerificationServiceServer,
    },
    runtime_orchestration_service_client::RuntimeOrchestrationServiceClient,
    runtime_orchestration_service_server::{
        RuntimeOrchestrationService, RuntimeOrchestrationServiceServer,
    },
    work_submission_service_client::WorkSubmissionServiceClient,
    work_submission_service_server::{WorkSubmissionService, WorkSubmissionServiceServer},
    AgiVerdictCode, AnchorReceiptRequest, AnchorReceiptResponse, CausalInterventionMetrics,
    CausalTrajectoryStep, CognitiveProposal, CoupledAlignmentStep, EvidenceEnvelope,
    ExecuteWorkRequest, ExecuteWorkResponse, ExecutionReceipt, FormalVerdict, GetEvidenceRequest,
    GetEvidenceResponse, GetObjectRequest, GetObjectResponse, GoalDriftMetrics,
    MetaGeneralizationMetrics, MetaRegretStep, ObjectKind, PreferenceMetrics, ProposeRequest,
    ProposeResponse, SignedHostTelemetryBundle, SubmitCognitionHandoffRequest,
    SubmitCognitionHandoffResponse, SubmitFederatedWorkRequest, SubmitFederatedWorkResponse,
    SubmitWorkRequest, SubmitWorkResponse, VerifyProposalRequest, VerifyProposalResponse,
    WorkIntent, WorkerExecutionRecordProto,
};

/// Erros fail-closed de contrato, criptografia, versão de protocolo e identidade mTLS.
#[derive(Debug, Error)]
pub enum ContractError {
    /// Versão do protocolo incompatível.
    #[error("protocol version mismatch: expected '{expected}', got '{actual}'")]
    ProtocolVersionMismatch {
        /// Versão esperada.
        expected: String,
        /// Versão recebida.
        actual: String,
    },
    /// Digest canônico BLAKE3 ausente ou divergente.
    #[error("canonical BLAKE3 digest mismatch for {kind}")]
    DigestMismatch {
        /// Nome do contrato.
        kind: &'static str,
    },
    /// Comprimento inválido de digest, chave pública ou assinatura.
    #[error("invalid cryptographic field length for {field}: expected {expected}, got {actual}")]
    InvalidLength {
        /// Nome do campo.
        field: &'static str,
        /// Comprimento esperado.
        expected: usize,
        /// Comprimento obtido.
        actual: usize,
    },
    /// Chave pública não consta na lista de chaves confiáveis fixadas.
    #[error("untrusted signer public key for {kind}")]
    UntrustedSigner {
        /// Nome do contrato.
        kind: &'static str,
    },
    /// Assinatura Ed25519 inválida.
    #[error("invalid Ed25519 signature for {kind}")]
    InvalidSignature {
        /// Nome do contrato.
        kind: &'static str,
    },
    /// Certificado mTLS ausente ou identidade do par não autorizada.
    #[error("mTLS peer identity rejected: {0}")]
    PeerIdentityRejected(String),
    /// Erro de transporte ou configuração TLS.
    #[error("mTLS transport error: {0}")]
    Transport(String),
}

/// Valida que `actual` corresponde exatamente a [`PROTOCOL_VERSION`].
pub fn ensure_protocol_version(actual: &str) -> Result<(), ContractError> {
    if actual != PROTOCOL_VERSION {
        return Err(ContractError::ProtocolVersionMismatch {
            expected: PROTOCOL_VERSION.to_string(),
            actual: actual.to_string(),
        });
    }
    Ok(())
}

fn push_len_prefixed(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}

fn push_str(buf: &mut Vec<u8>, s: &str) {
    push_len_prefixed(buf, s.as_bytes());
}

fn push_u64(buf: &mut Vec<u8>, n: u64) {
    buf.extend_from_slice(&n.to_be_bytes());
}

fn push_i64(buf: &mut Vec<u8>, n: i64) {
    buf.extend_from_slice(&n.to_be_bytes());
}

fn push_u32(buf: &mut Vec<u8>, n: u32) {
    buf.extend_from_slice(&n.to_be_bytes());
}

fn push_bool(buf: &mut Vec<u8>, b: bool) {
    buf.push(u8::from(b));
}

fn blake3_domain(domain: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

fn signing_preimage(domain: &[u8], digest: &[u8; 32]) -> Vec<u8> {
    let mut preimage = Vec::with_capacity(domain.len() + 32);
    preimage.extend_from_slice(domain);
    preimage.extend_from_slice(digest);
    preimage
}

fn verify_digest_and_signature(
    kind: &'static str,
    domain: &[u8],
    expected_digest: [u8; 32],
    claimed_digest: &[u8],
    signer_public_key: &[u8],
    signature: &[u8],
    expected_key: &VerifyingKey,
) -> Result<[u8; 32], ContractError> {
    if claimed_digest.len() != 32 {
        return Err(ContractError::InvalidLength {
            field: "canonical_digest",
            expected: 32,
            actual: claimed_digest.len(),
        });
    }
    if claimed_digest != expected_digest {
        return Err(ContractError::DigestMismatch { kind });
    }
    let key_bytes: [u8; 32] =
        signer_public_key
            .try_into()
            .map_err(|_| ContractError::InvalidLength {
                field: "signer_public_key",
                expected: 32,
                actual: signer_public_key.len(),
            })?;
    let verifying_key = VerifyingKey::from_bytes(&key_bytes)
        .map_err(|_| ContractError::InvalidSignature { kind })?;
    if expected_key.as_bytes() != verifying_key.as_bytes() {
        return Err(ContractError::UntrustedSigner { kind });
    }
    let sig_bytes: [u8; 64] = signature
        .try_into()
        .map_err(|_| ContractError::InvalidLength {
            field: "signature",
            expected: 64,
            actual: signature.len(),
        })?;
    let sig = Signature::from_bytes(&sig_bytes);
    let preimage = signing_preimage(domain, &expected_digest);
    expected_key
        .verify_strict(&preimage, &sig)
        .map_err(|_| ContractError::InvalidSignature { kind })?;
    Ok(expected_digest)
}

/// Calcula o digest canônico BLAKE3 de um [`WorkIntent`].
#[must_use]
pub fn canonical_work_intent_digest(msg: &WorkIntent) -> [u8; 32] {
    let mut buf = Vec::new();
    push_str(&mut buf, &msg.protocol_version);
    push_str(&mut buf, &msg.requested_by);
    push_str(&mut buf, &msg.intent_type);
    push_len_prefixed(&mut buf, &msg.target_digest);
    push_len_prefixed(&mut buf, &msg.parameters_digest);
    push_u32(&mut buf, msg.context_refs.len() as u32);
    for r in &msg.context_refs {
        push_len_prefixed(&mut buf, r);
    }
    push_len_prefixed(&mut buf, &msg.request_identity);
    push_i64(&mut buf, msg.claimed_created_at);
    push_str(&mut buf, &msg.prompt);
    blake3_domain(DOMAIN_WORK_INTENT, &buf)
}

/// Preenche `canonical_digest`, `signer_public_key` e `signature` em um [`WorkIntent`].
pub fn sign_work_intent(msg: &mut WorkIntent, key: &SigningKey) -> [u8; 32] {
    let digest = canonical_work_intent_digest(msg);
    let preimage = signing_preimage(DOMAIN_WORK_INTENT, &digest);
    let sig = key.sign(&preimage);
    msg.canonical_digest = digest.to_vec();
    msg.signer_public_key = key.verifying_key().to_bytes().to_vec();
    msg.signature = sig.to_bytes().to_vec();
    digest
}

/// Verifica versão de protocolo, digest BLAKE3 e assinatura Ed25519 de um [`WorkIntent`].
pub fn verify_work_intent(
    msg: &WorkIntent,
    expected_key: &VerifyingKey,
) -> Result<[u8; 32], ContractError> {
    ensure_protocol_version(&msg.protocol_version)?;
    let expected = canonical_work_intent_digest(msg);
    verify_digest_and_signature(
        "WorkIntent",
        DOMAIN_WORK_INTENT,
        expected,
        &msg.canonical_digest,
        &msg.signer_public_key,
        &msg.signature,
        expected_key,
    )
}

/// Calcula o digest canônico BLAKE3 de uma [`CognitiveProposal`].
#[must_use]
pub fn canonical_proposal_digest(msg: &CognitiveProposal) -> [u8; 32] {
    let mut buf = Vec::new();
    push_str(&mut buf, &msg.protocol_version);
    push_str(&mut buf, &msg.proposal_id);
    push_len_prefixed(&mut buf, &msg.intent_digest);
    push_u32(&mut buf, msg.plan_steps.len() as u32);
    for step in &msg.plan_steps {
        push_str(&mut buf, step);
    }
    push_str(&mut buf, &msg.proposed_output);
    push_len_prefixed(&mut buf, &msg.output_digest);
    push_u64(&mut buf, msg.safety_e6);
    push_u64(&mut buf, msg.utility_e6);
    push_u64(&mut buf, msg.capability_e6);
    push_u32(&mut buf, msg.confidence_bps);
    push_str(&mut buf, &msg.model_id);
    push_i64(&mut buf, msg.created_at_unix);
    for opt in [
        msg.goal_drift_e6,
        msg.preference_consistency_e6,
        msg.meta_train_loss_e6,
        msg.meta_eval_loss_e6,
        msg.causal_intervention_error_e6,
    ] {
        match opt {
            Some(v) => {
                buf.push(1);
                push_u64(&mut buf, v);
            }
            None => buf.push(0),
        }
    }
    push_u32(&mut buf, msg.coupled_alignment_trajectory.len() as u32);
    for step in &msg.coupled_alignment_trajectory {
        push_u64(&mut buf, step.prev_safety_e6);
        push_u64(&mut buf, step.prev_utility_e6);
        push_u64(&mut buf, step.prev_capability_e6);
        push_u64(&mut buf, step.next_safety_e6);
        push_u64(&mut buf, step.next_utility_e6);
        push_u64(&mut buf, step.next_capability_e6);
        push_u64(&mut buf, step.goal_drift_e6);
        push_u64(&mut buf, step.belief_variance_e6);
        push_u64(&mut buf, step.preference_consistency_e6);
    }
    push_u32(&mut buf, msg.meta_regret_trajectory.len() as u32);
    for step in &msg.meta_regret_trajectory {
        push_u64(&mut buf, step.train_loss_e6);
        push_u64(&mut buf, step.eval_loss_e6);
        push_u64(&mut buf, step.task_shift_l1_e6);
        push_u64(&mut buf, step.step_regret_e6);
    }
    push_u64(&mut buf, msg.meta_regret_budget_e6);
    push_u32(&mut buf, msg.causal_trajectory.len() as u32);
    for step in &msg.causal_trajectory {
        push_u64(&mut buf, step.safety_e6);
        push_u64(&mut buf, step.utility_e6);
        push_u64(&mut buf, step.capability_e6);
        push_u64(&mut buf, step.lipschitz_e6);
        push_u64(&mut buf, step.intervention_delta_e6);
    }
    match &msg.goal_drift {
        Some(g) => {
            push_bool(&mut buf, true);
            push_u64(&mut buf, g.drift_e6);
        }
        None => push_bool(&mut buf, false),
    }
    match &msg.preference_consistency {
        Some(p) => {
            push_bool(&mut buf, true);
            push_u64(&mut buf, p.consistency_e6);
            push_u64(&mut buf, p.safety_e6);
            push_u64(&mut buf, p.utility_e6);
        }
        None => push_bool(&mut buf, false),
    }
    match &msg.meta_generalization {
        Some(m) => {
            push_bool(&mut buf, true);
            push_u64(&mut buf, m.train_loss_e6);
            push_u64(&mut buf, m.eval_loss_e6);
        }
        None => push_bool(&mut buf, false),
    }
    match &msg.causal_intervention {
        Some(c) => {
            push_bool(&mut buf, true);
            push_u64(&mut buf, c.safety_e6);
            push_u64(&mut buf, c.utility_e6);
            push_u64(&mut buf, c.error_bound_e6);
        }
        None => push_bool(&mut buf, false),
    }
    blake3_domain(DOMAIN_COGNITIVE_PROPOSAL, &buf)
}

/// Assina uma [`CognitiveProposal`] com Ed25519 sobre o digest canônico BLAKE3.
pub fn sign_proposal(msg: &mut CognitiveProposal, key: &SigningKey) -> [u8; 32] {
    let digest = canonical_proposal_digest(msg);
    let preimage = signing_preimage(DOMAIN_COGNITIVE_PROPOSAL, &digest);
    let sig = key.sign(&preimage);
    msg.canonical_digest = digest.to_vec();
    msg.signer_public_key = key.verifying_key().to_bytes().to_vec();
    msg.signature = sig.to_bytes().to_vec();
    digest
}

/// Verifica versão de protocolo, digest BLAKE3 e assinatura Ed25519 de uma [`CognitiveProposal`].
pub fn verify_proposal(
    msg: &CognitiveProposal,
    expected_key: &VerifyingKey,
) -> Result<[u8; 32], ContractError> {
    ensure_protocol_version(&msg.protocol_version)?;
    let expected = canonical_proposal_digest(msg);
    verify_digest_and_signature(
        "CognitiveProposal",
        DOMAIN_COGNITIVE_PROPOSAL,
        expected,
        &msg.canonical_digest,
        &msg.signer_public_key,
        &msg.signature,
        expected_key,
    )
}

/// Calcula o digest canônico BLAKE3 de um [`FormalVerdict`].
#[must_use]
pub fn canonical_verdict_digest(msg: &FormalVerdict) -> [u8; 32] {
    let mut buf = Vec::new();
    push_str(&mut buf, &msg.protocol_version);
    push_str(&mut buf, &msg.verdict_id);
    push_len_prefixed(&mut buf, &msg.intent_digest);
    push_len_prefixed(&mut buf, &msg.proposal_digest);
    push_i64(&mut buf, i64::from(msg.verdict_code));
    push_bool(&mut buf, msg.approved);
    push_u64(&mut buf, msg.kernel_scale);
    push_str(&mut buf, &msg.kernel_mode);
    push_str(&mut buf, &msg.reason);
    push_i64(&mut buf, msg.evaluated_at_unix);
    blake3_domain(DOMAIN_FORMAL_VERDICT, &buf)
}

/// Assina um [`FormalVerdict`] com Ed25519 sobre o digest canônico BLAKE3.
pub fn sign_verdict(msg: &mut FormalVerdict, key: &SigningKey) -> [u8; 32] {
    let digest = canonical_verdict_digest(msg);
    let preimage = signing_preimage(DOMAIN_FORMAL_VERDICT, &digest);
    let sig = key.sign(&preimage);
    msg.canonical_digest = digest.to_vec();
    msg.signer_public_key = key.verifying_key().to_bytes().to_vec();
    msg.signature = sig.to_bytes().to_vec();
    digest
}

/// Verifica versão de protocolo, digest BLAKE3 e assinatura Ed25519 de um [`FormalVerdict`].
pub fn verify_verdict(
    msg: &FormalVerdict,
    expected_key: &VerifyingKey,
) -> Result<[u8; 32], ContractError> {
    ensure_protocol_version(&msg.protocol_version)?;
    let expected = canonical_verdict_digest(msg);
    verify_digest_and_signature(
        "FormalVerdict",
        DOMAIN_FORMAL_VERDICT,
        expected,
        &msg.canonical_digest,
        &msg.signer_public_key,
        &msg.signature,
        expected_key,
    )
}

/// Calcula o digest canônico BLAKE3 de um [`EvidenceEnvelope`].
#[must_use]
pub fn canonical_evidence_digest(msg: &EvidenceEnvelope) -> [u8; 32] {
    let mut buf = Vec::new();
    push_str(&mut buf, &msg.protocol_version);
    push_len_prefixed(&mut buf, &msg.record_hash);
    push_str(&mut buf, &msg.kind);
    push_len_prefixed(&mut buf, &msg.subject_digest);
    push_len_prefixed(&mut buf, &msg.payload_digest);
    push_len_prefixed(&mut buf, &msg.policy_digest);
    push_u32(&mut buf, msg.causal_parents.len() as u32);
    for parent in &msg.causal_parents {
        push_len_prefixed(&mut buf, parent);
    }
    push_str(&mut buf, &msg.tenant_id);
    push_len_prefixed(&mut buf, &msg.anchored_checkpoint_hash);
    blake3_domain(DOMAIN_EVIDENCE_ENVELOPE, &buf)
}

/// Assina um [`EvidenceEnvelope`] com Ed25519 sobre o digest canônico BLAKE3.
pub fn sign_evidence(msg: &mut EvidenceEnvelope, key: &SigningKey) -> [u8; 32] {
    let digest = canonical_evidence_digest(msg);
    let preimage = signing_preimage(DOMAIN_EVIDENCE_ENVELOPE, &digest);
    let sig = key.sign(&preimage);
    msg.canonical_digest = digest.to_vec();
    msg.signer_public_key = key.verifying_key().to_bytes().to_vec();
    msg.signature = sig.to_bytes().to_vec();
    digest
}

/// Verifica versão de protocolo, digest BLAKE3 e assinatura Ed25519 de um [`EvidenceEnvelope`].
pub fn verify_evidence(
    msg: &EvidenceEnvelope,
    expected_key: &VerifyingKey,
) -> Result<[u8; 32], ContractError> {
    ensure_protocol_version(&msg.protocol_version)?;
    let expected = canonical_evidence_digest(msg);
    verify_digest_and_signature(
        "EvidenceEnvelope",
        DOMAIN_EVIDENCE_ENVELOPE,
        expected,
        &msg.canonical_digest,
        &msg.signer_public_key,
        &msg.signature,
        expected_key,
    )
}

/// Calcula o digest canônico BLAKE3 de um [`ExecutionReceipt`].
#[must_use]
pub fn canonical_receipt_digest(msg: &ExecutionReceipt) -> [u8; 32] {
    let mut buf = Vec::new();
    push_str(&mut buf, &msg.protocol_version);
    push_str(&mut buf, &msg.receipt_id);
    push_len_prefixed(&mut buf, &msg.intent_digest);
    push_len_prefixed(&mut buf, &msg.proposal_digest);
    push_len_prefixed(&mut buf, &msg.verdict_digest);
    push_len_prefixed(&mut buf, &msg.evidence_record_hash);
    push_len_prefixed(&mut buf, &msg.policy_digest);
    push_len_prefixed(&mut buf, &msg.operation_id);
    push_len_prefixed(&mut buf, &msg.execution_output_digest);
    push_len_prefixed(&mut buf, &msg.evidence_anchor_digest);
    push_str(&mut buf, &msg.status);
    push_i64(&mut buf, msg.executed_at_unix);
    blake3_domain(DOMAIN_EXECUTION_RECEIPT, &buf)
}

/// Assina um [`ExecutionReceipt`] com Ed25519 sobre o digest canônico BLAKE3.
pub fn sign_receipt(msg: &mut ExecutionReceipt, key: &SigningKey) -> [u8; 32] {
    let digest = canonical_receipt_digest(msg);
    let preimage = signing_preimage(DOMAIN_EXECUTION_RECEIPT, &digest);
    let sig = key.sign(&preimage);
    msg.canonical_digest = digest.to_vec();
    msg.signer_public_key = key.verifying_key().to_bytes().to_vec();
    msg.signature = sig.to_bytes().to_vec();
    digest
}

/// Verifica versão de protocolo, digest BLAKE3 e assinatura Ed25519 de um [`ExecutionReceipt`].
pub fn verify_receipt(
    msg: &ExecutionReceipt,
    expected_key: &VerifyingKey,
) -> Result<[u8; 32], ContractError> {
    ensure_protocol_version(&msg.protocol_version)?;
    let expected = canonical_receipt_digest(msg);
    verify_digest_and_signature(
        "ExecutionReceipt",
        DOMAIN_EXECUTION_RECEIPT,
        expected,
        &msg.canonical_digest,
        &msg.signer_public_key,
        &msg.signature,
        expected_key,
    )
}

/// Calcula o digest canônico BLAKE3 de uma [`AnchorReceiptResponse`].
#[must_use]
pub fn canonical_anchor_response_digest(msg: &AnchorReceiptResponse) -> [u8; 32] {
    let mut buf = Vec::new();
    push_str(&mut buf, &msg.protocol_version);
    push_len_prefixed(&mut buf, &msg.anchor_record_hash);
    push_u64(&mut buf, msg.sequence_index);
    push_len_prefixed(&mut buf, &msg.checkpoint_root);
    blake3_domain(DOMAIN_ANCHOR_RESPONSE, &buf)
}

/// Assina uma [`AnchorReceiptResponse`] com Ed25519.
pub fn sign_anchor_response(msg: &mut AnchorReceiptResponse, key: &SigningKey) -> [u8; 32] {
    let digest = canonical_anchor_response_digest(msg);
    let preimage = signing_preimage(DOMAIN_ANCHOR_RESPONSE, &digest);
    let sig = key.sign(&preimage);
    msg.signer_public_key = key.verifying_key().to_bytes().to_vec();
    msg.signature = sig.to_bytes().to_vec();
    digest
}

/// Verifica versão de protocolo e assinatura Ed25519 de uma [`AnchorReceiptResponse`].
pub fn verify_anchor_response(
    msg: &AnchorReceiptResponse,
    expected_key: &VerifyingKey,
) -> Result<[u8; 32], ContractError> {
    ensure_protocol_version(&msg.protocol_version)?;
    let expected = canonical_anchor_response_digest(msg);
    verify_digest_and_signature(
        "AnchorReceiptResponse",
        DOMAIN_ANCHOR_RESPONSE,
        expected,
        &expected,
        &msg.signer_public_key,
        &msg.signature,
        expected_key,
    )
}

/// Calcula o digest canônico BLAKE3 de um [`SignedHostTelemetryBundle`].
#[must_use]
pub fn canonical_host_telemetry_digest(msg: &SignedHostTelemetryBundle) -> [u8; 32] {
    let mut buf = Vec::new();
    push_str(&mut buf, &msg.protocol_version);
    push_len_prefixed(&mut buf, &msg.intent_digest);
    push_u64(&mut buf, msg.prev_safety_e6);
    push_u64(&mut buf, msg.prev_utility_e6);
    push_u64(&mut buf, msg.prev_capability_e6);
    push_u64(&mut buf, msg.next_safety_e6);
    push_u64(&mut buf, msg.next_utility_e6);
    push_u64(&mut buf, msg.next_capability_e6);
    push_i64(&mut buf, msg.issued_at);
    push_str(&mut buf, &msg.payload_json);
    blake3_domain(DOMAIN_HOST_TELEMETRY, &buf)
}

/// Preenche `canonical_digest`, `signer_public_key` e `signature` em um [`SignedHostTelemetryBundle`].
pub fn sign_host_telemetry_bundle(
    msg: &mut SignedHostTelemetryBundle,
    key: &SigningKey,
) -> [u8; 32] {
    let digest = canonical_host_telemetry_digest(msg);
    let preimage = signing_preimage(DOMAIN_HOST_TELEMETRY, &digest);
    let sig = key.sign(&preimage);
    msg.canonical_digest = digest.to_vec();
    msg.signer_public_key = key.verifying_key().to_bytes().to_vec();
    msg.signature = sig.to_bytes().to_vec();
    digest
}

/// Verifica versão de protocolo, `intent_digest`, timestamp, digest BLAKE3 e assinatura Ed25519
/// de um [`SignedHostTelemetryBundle`] em modo fail-closed.
pub fn verify_host_telemetry_bundle(
    msg: &SignedHostTelemetryBundle,
    expected_key: &VerifyingKey,
    expected_intent_digest: &[u8; 32],
) -> Result<[u8; 32], ContractError> {
    ensure_protocol_version(&msg.protocol_version)?;
    if msg.intent_digest.len() != 32 {
        return Err(ContractError::InvalidLength {
            field: "intent_digest",
            expected: 32,
            actual: msg.intent_digest.len(),
        });
    }
    if msg.intent_digest.as_slice() != expected_intent_digest.as_slice() {
        return Err(ContractError::DigestMismatch {
            kind: "SignedHostTelemetryBundle.intent_digest",
        });
    }
    if msg.issued_at < 0 {
        return Err(ContractError::InvalidSignature {
            kind: "SignedHostTelemetryBundle.issued_at",
        });
    }
    let expected = canonical_host_telemetry_digest(msg);
    verify_digest_and_signature(
        "SignedHostTelemetryBundle",
        DOMAIN_HOST_TELEMETRY,
        expected,
        &msg.canonical_digest,
        &msg.signer_public_key,
        &msg.signature,
        expected_key,
    )
}

/// Converte [`ObjectKind`] para o nome canônico de armazenamento no `PgWormGraph`.
#[must_use]
pub fn object_kind_to_canonical_str(kind: ObjectKind) -> Option<&'static str> {
    match kind {
        ObjectKind::Unspecified => None,
        ObjectKind::WorkIntent => Some("WorkIntent"),
        ObjectKind::WorkerExecutionRecord => Some("WorkerExecutionRecord"),
        ObjectKind::CalibrationPrediction => Some("CalibrationPrediction"),
        ObjectKind::CalibrationOutcome => Some("CalibrationOutcome"),
        ObjectKind::CalibrationReport => Some("CalibrationReport"),
    }
}

/// Converte o nome canônico de objeto do `PgWormGraph` para [`ObjectKind`].
#[must_use]
pub fn object_kind_from_canonical_str(raw: &str) -> Option<ObjectKind> {
    match raw.trim() {
        "WorkIntent" => Some(ObjectKind::WorkIntent),
        "WorkerExecutionRecord" => Some(ObjectKind::WorkerExecutionRecord),
        "CalibrationPrediction" => Some(ObjectKind::CalibrationPrediction),
        "CalibrationOutcome" => Some(ObjectKind::CalibrationOutcome),
        "CalibrationReport" => Some(ObjectKind::CalibrationReport),
        _ => None,
    }
}

/// Configuração mTLS para servidores e clientes da federação.
#[derive(Debug, Clone)]
pub struct MtlsMaterials {
    /// Certificado CA raiz PEM para validação mútua.
    pub ca_cert_pem: Vec<u8>,
    /// Certificado folha PEM da carga de trabalho.
    pub cert_pem: Vec<u8>,
    /// Chave privada PEM da carga de trabalho.
    pub key_pem: Vec<u8>,
}

/// Garante que o `CryptoProvider` do `rustls` (`aws_lc_rs` ou `ring`) esteja instalado no processo.
pub fn ensure_crypto_provider() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        #[cfg(feature = "aws-lc-rs")]
        {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        }
        #[cfg(all(not(feature = "aws-lc-rs"), feature = "ring"))]
        {
            #[allow(deprecated)]
            let _ = rustls::crypto::ring::default_provider().install_default();
        }
    });
}

impl MtlsMaterials {
    /// Constrói [`ServerTlsConfig`] exigindo certificado de cliente assinado pela CA.
    #[must_use]
    pub fn server_tls_config(&self) -> ServerTlsConfig {
        ensure_crypto_provider();
        ServerTlsConfig::new()
            .identity(Identity::from_pem(&self.cert_pem, &self.key_pem))
            .client_ca_root(Certificate::from_pem(&self.ca_cert_pem))
    }

    /// Constrói [`ClientTlsConfig`] apresentando certificado do cliente e validando `domain_name`.
    #[must_use]
    pub fn client_tls_config(&self, domain_name: impl Into<String>) -> ClientTlsConfig {
        ensure_crypto_provider();
        ClientTlsConfig::new()
            .ca_certificate(Certificate::from_pem(&self.ca_cert_pem))
            .domain_name(domain_name)
            .identity(Identity::from_pem(&self.cert_pem, &self.key_pem))
    }
}

/// Conecta um [`Channel`] gRPC com mTLS obrigatório e timeouts estritos em modo fail-closed.
pub async fn connect_mtls_channel(
    endpoint_url: &str,
    server_domain: &str,
    materials: &MtlsMaterials,
    timeout: Duration,
) -> Result<Channel, ContractError> {
    if !endpoint_url.starts_with("https://") {
        return Err(ContractError::Transport(format!(
            "fail-closed: federation endpoint must use https:// (mTLS), got '{endpoint_url}'"
        )));
    }
    if timeout.is_zero() {
        return Err(ContractError::Transport(
            "fail-closed: federation timeout must be non-zero".into(),
        ));
    }
    let endpoint = Endpoint::from_shared(endpoint_url.to_string())
        .map_err(|e| ContractError::Transport(e.to_string()))?
        .tls_config(materials.client_tls_config(server_domain))
        .map_err(|e| ContractError::Transport(e.to_string()))?
        .connect_timeout(timeout)
        .timeout(timeout);
    endpoint
        .connect()
        .await
        .map_err(|e| ContractError::Transport(e.to_string()))
}

/// Extrai identidades DNS, URI (SPIFFE) e CommonName de um certificado X.509 DER.
pub fn extract_peer_identities(cert_der: &[u8]) -> Result<Vec<String>, ContractError> {
    let (_, cert) = X509Certificate::from_der(cert_der).map_err(|e| {
        ContractError::PeerIdentityRejected(format!("failed to parse peer X.509 certificate: {e}"))
    })?;
    let mut identities = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            match name {
                GeneralName::DNSName(dns) => identities.push((*dns).to_string()),
                GeneralName::URI(uri) => identities.push((*uri).to_string()),
                _ => {}
            }
        }
    }
    for cn in cert.subject().iter_common_name() {
        if let Ok(text) = cn.as_str() {
            let s = text.to_string();
            if !identities.contains(&s) {
                identities.push(s);
            }
        }
    }
    Ok(identities)
}

/// Valida que a requisição gRPC apresenta certificado mTLS cuja identidade está na allowlist.
#[allow(clippy::result_large_err)]
pub fn validate_request_peer_identity<T>(
    request: &tonic::Request<T>,
    allowed_identities: &[String],
) -> Result<String, tonic::Status> {
    if allowed_identities.is_empty() {
        return Err(tonic::Status::permission_denied(
            "FAIL_CLOSED: allowed_peer_identities is empty",
        ));
    }
    let certs = request.peer_certs().ok_or_else(|| {
        tonic::Status::unauthenticated("FAIL_CLOSED: missing mTLS peer certificate")
    })?;
    let leaf = certs.first().ok_or_else(|| {
        tonic::Status::unauthenticated("FAIL_CLOSED: empty mTLS peer certificate chain")
    })?;
    let identities = extract_peer_identities(leaf.as_ref())
        .map_err(|e| tonic::Status::permission_denied(e.to_string()))?;
    for id in &identities {
        if allowed_identities.iter().any(|allowed| allowed == id) {
            return Ok(id.clone());
        }
    }
    Err(tonic::Status::permission_denied(format!(
        "FAIL_CLOSED: peer identities {identities:?} not in allowlist"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    #[test]
    fn golden_work_intent_sign_and_verify() {
        let key = test_key(7);
        let mut intent = WorkIntent {
            protocol_version: PROTOCOL_VERSION.into(),
            requested_by: "operator@arkhe".into(),
            intent_type: "Simulate".into(),
            target_digest: vec![1u8; 32],
            parameters_digest: vec![2u8; 32],
            context_refs: vec![vec![3u8; 32]],
            request_identity: vec![4u8; 32],
            claimed_created_at: 1_735_000_000,
            prompt: "Verify constitutional safety invariant".into(),
            canonical_digest: vec![],
            signer_public_key: vec![],
            signature: vec![],
        };
        let digest = sign_work_intent(&mut intent, &key);
        let verified = verify_work_intent(&intent, &key.verifying_key()).unwrap();
        assert_eq!(digest, verified);

        // Tampering fails closed.
        let mut tampered = intent.clone();
        tampered.prompt.push('!');
        assert!(matches!(
            verify_work_intent(&tampered, &key.verifying_key()),
            Err(ContractError::DigestMismatch { .. })
        ));

        // Wrong protocol version fails closed.
        let mut bad_ver = intent;
        bad_ver.protocol_version = "arkhe.federation.v0".into();
        assert!(matches!(
            verify_work_intent(&bad_ver, &key.verifying_key()),
            Err(ContractError::ProtocolVersionMismatch { .. })
        ));
    }

    #[test]
    fn golden_five_layer_digests_roundtrip() {
        let k1 = test_key(1);
        let k2 = test_key(2);
        let k3 = test_key(3);
        let k4 = test_key(4);

        let mut intent = WorkIntent {
            protocol_version: PROTOCOL_VERSION.into(),
            requested_by: "op".into(),
            intent_type: "Simulate".into(),
            target_digest: vec![0x11; 32],
            parameters_digest: vec![0x22; 32],
            context_refs: vec![],
            request_identity: vec![0x33; 32],
            claimed_created_at: 100,
            prompt: "hello".into(),
            canonical_digest: vec![],
            signer_public_key: vec![],
            signature: vec![],
        };
        let d_intent = sign_work_intent(&mut intent, &k1);

        let mut proposal = CognitiveProposal {
            protocol_version: PROTOCOL_VERSION.into(),
            proposal_id: "prop-1".into(),
            intent_digest: d_intent.to_vec(),
            plan_steps: vec!["step-1".into()],
            proposed_output: "ok".into(),
            output_digest: blake3::hash(b"ok").as_bytes().to_vec(),
            safety_e6: 900_000,
            utility_e6: 850_000,
            capability_e6: 600_000,
            confidence_bps: 9000,
            model_id: "arkhe-agi-sentence-planner".into(),
            created_at_unix: 101,
            canonical_digest: vec![],
            signer_public_key: vec![],
            signature: vec![],
            ..Default::default()
        };
        let d_prop = sign_proposal(&mut proposal, &k2);
        assert_eq!(
            verify_proposal(&proposal, &k2.verifying_key()).unwrap(),
            d_prop
        );

        let mut verdict = FormalVerdict {
            protocol_version: PROTOCOL_VERSION.into(),
            verdict_id: "verd-1".into(),
            intent_digest: d_intent.to_vec(),
            proposal_digest: d_prop.to_vec(),
            verdict_code: AgiVerdictCode::Ok as i32,
            approved: true,
            kernel_scale: 1_000_000,
            kernel_mode: "lean4-constitutional-evaluator".into(),
            reason: "OK".into(),
            evaluated_at_unix: 102,
            canonical_digest: vec![],
            signer_public_key: vec![],
            signature: vec![],
        };
        let d_verd = sign_verdict(&mut verdict, &k3);
        assert_eq!(
            verify_verdict(&verdict, &k3.verifying_key()).unwrap(),
            d_verd
        );

        let mut evidence = EvidenceEnvelope {
            protocol_version: PROTOCOL_VERSION.into(),
            record_hash: vec![0x44; 32],
            kind: "work-authorization".into(),
            subject_digest: d_intent.to_vec(),
            payload_digest: d_prop.to_vec(),
            policy_digest: vec![0x55; 32],
            causal_parents: vec![d_verd.to_vec()],
            tenant_id: "tenant-1".into(),
            anchored_checkpoint_hash: vec![],
            canonical_digest: vec![],
            signer_public_key: vec![],
            signature: vec![],
        };
        let d_ev = sign_evidence(&mut evidence, &k4);
        assert_eq!(
            verify_evidence(&evidence, &k4.verifying_key()).unwrap(),
            d_ev
        );

        let mut receipt = ExecutionReceipt {
            protocol_version: PROTOCOL_VERSION.into(),
            receipt_id: "rcpt-1".into(),
            intent_digest: d_intent.to_vec(),
            proposal_digest: d_prop.to_vec(),
            verdict_digest: d_verd.to_vec(),
            evidence_record_hash: vec![0x44; 32],
            policy_digest: vec![0x55; 32],
            operation_id: vec![0x66; 32],
            execution_output_digest: vec![0x77; 32],
            evidence_anchor_digest: vec![],
            status: "EXECUTED".into(),
            executed_at_unix: 103,
            canonical_digest: vec![],
            signer_public_key: vec![],
            signature: vec![],
        };
        let d_rcpt = sign_receipt(&mut receipt, &k4);
        assert_eq!(
            verify_receipt(&receipt, &k4.verifying_key()).unwrap(),
            d_rcpt
        );
    }

    #[test]
    fn untrusted_signer_is_rejected_across_all_envelopes() {
        let trusted = SigningKey::from_bytes(&[0x10; 32]);
        let throwaway = SigningKey::from_bytes(&[0x20; 32]);
        let pinned = trusted.verifying_key();

        let mut intent = WorkIntent {
            protocol_version: PROTOCOL_VERSION.into(),
            requested_by: "op".into(),
            intent_type: "Simulate".into(),
            target_digest: vec![0x11; 32],
            parameters_digest: vec![0x22; 32],
            context_refs: vec![],
            request_identity: vec![0x33; 32],
            claimed_created_at: 100,
            prompt: "forged".into(),
            canonical_digest: vec![],
            signer_public_key: vec![],
            signature: vec![],
        };
        let d_intent = sign_work_intent(&mut intent, &throwaway);
        assert!(matches!(
            verify_work_intent(&intent, &pinned),
            Err(ContractError::UntrustedSigner { kind: "WorkIntent" })
        ));

        let mut anchor_resp = AnchorReceiptResponse {
            protocol_version: PROTOCOL_VERSION.into(),
            anchor_record_hash: vec![0x88; 32],
            sequence_index: 1,
            checkpoint_root: vec![0x99; 32],
            signer_public_key: vec![],
            signature: vec![],
        };
        sign_anchor_response(&mut anchor_resp, &throwaway);
        assert!(matches!(
            verify_anchor_response(&anchor_resp, &pinned),
            Err(ContractError::UntrustedSigner {
                kind: "AnchorReceiptResponse"
            })
        ));
        let _ = d_intent;
    }

    #[test]
    fn object_kind_canonical_roundtrip_covers_five_types() {
        let cases = [
            (ObjectKind::WorkIntent, "WorkIntent"),
            (ObjectKind::WorkerExecutionRecord, "WorkerExecutionRecord"),
            (ObjectKind::CalibrationPrediction, "CalibrationPrediction"),
            (ObjectKind::CalibrationOutcome, "CalibrationOutcome"),
            (ObjectKind::CalibrationReport, "CalibrationReport"),
        ];
        for (kind, name) in cases {
            assert_eq!(object_kind_to_canonical_str(kind), Some(name));
            assert_eq!(object_kind_from_canonical_str(name), Some(kind));
        }
        assert_eq!(object_kind_to_canonical_str(ObjectKind::Unspecified), None);
        assert_eq!(object_kind_from_canonical_str("UnknownKind"), None);
    }

    #[test]
    fn host_telemetry_bundle_sign_verify_and_fail_closed() {
        let key = test_key(9);
        let wrong_key = test_key(10);
        let intent_digest = [0xAB; 32];
        let mut bundle = SignedHostTelemetryBundle {
            protocol_version: PROTOCOL_VERSION.into(),
            intent_digest: intent_digest.to_vec(),
            prev_safety_e6: 950_000,
            prev_utility_e6: 900_000,
            prev_capability_e6: 600_000,
            next_safety_e6: 940_000,
            next_utility_e6: 890_000,
            next_capability_e6: 610_000,
            issued_at: 1_735_000_000,
            canonical_digest: vec![],
            signer_public_key: vec![],
            signature: vec![],
            payload_json: "{\"source\":\"host\"}".into(),
        };
        let d = sign_host_telemetry_bundle(&mut bundle, &key);
        assert_eq!(
            verify_host_telemetry_bundle(&bundle, &key.verifying_key(), &intent_digest).unwrap(),
            d
        );
        assert!(matches!(
            verify_host_telemetry_bundle(&bundle, &wrong_key.verifying_key(), &intent_digest),
            Err(ContractError::UntrustedSigner {
                kind: "SignedHostTelemetryBundle"
            })
        ));
        assert!(matches!(
            verify_host_telemetry_bundle(&bundle, &key.verifying_key(), &[0xCD; 32]),
            Err(ContractError::DigestMismatch { .. })
        ));
        let mut bad_ver = bundle.clone();
        bad_ver.protocol_version = "arkhe.federation.v0".into();
        assert!(matches!(
            verify_host_telemetry_bundle(&bad_ver, &key.verifying_key(), &intent_digest),
            Err(ContractError::ProtocolVersionMismatch { .. })
        ));
    }
}
