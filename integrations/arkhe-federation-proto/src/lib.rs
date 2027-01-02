//! Contrato canônico Protobuf e gRPC (`arkhe.federation.v1`) entre as cinco camadas:
//! `WorkIntent`, `CognitiveProposal`, `FormalVerdict`, `EvidenceEnvelope` e `ExecutionReceipt`.
//!
//! Todos os envelopes são protegidos por digests canônicos BLAKE3 com separação
//! de domínio e assinaturas Ed25519 verificadas em modo fail-closed, sobre canais mTLS
//! com validação explícita de identidade do par.

#![deny(unsafe_code)]

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::collections::{HashMap, HashSet};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, RwLock,
};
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

/// Intervalo padrão de keep-alive HTTP/2 para canais e servidores mTLS.
pub const DEFAULT_HTTP2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(30);

/// Timeout padrão de keep-alive HTTP/2 para detecção de pares inativos.
pub const DEFAULT_HTTP2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// Limite padrão de requisições concorrentes por conexão HTTP/2 em servidores gRPC mTLS.
pub const DEFAULT_GRPC_CONCURRENCY_LIMIT_PER_CONNECTION: usize = 64;

/// Número máximo padrão de retentativas em falhas transitórias no fan-out de quarentena.
pub const DEFAULT_QUARANTINE_FANOUT_MAX_RETRIES: usize = 2;

/// Backoff base padrão para retentativas exponenciais curtas no fan-out de quarentena.
pub const DEFAULT_QUARANTINE_FANOUT_BASE_BACKOFF: Duration = Duration::from_millis(20);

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
/// Domínio BLAKE3 canônico para `PrepareVote`.
pub const DOMAIN_PREPARE_VOTE: &[u8] = b"AKG:FEDERATION:PREPARE_VOTE:v1\0";
/// Domínio BLAKE3 canônico para `CommitCertificate`.
pub const DOMAIN_COMMIT_CERTIFICATE: &[u8] = b"AKG:FEDERATION:COMMIT_CERT:v1\0";
/// Domínio BLAKE3 canônico para `AuthorityToken`.
pub const DOMAIN_AUTHORITY_TOKEN: &[u8] = b"AKG:FEDERATION:AUTHORITY_TOKEN:v1\0";
/// Modo obrigatório do kernel formal Lean 4 FFI.
pub const REQUIRED_LEAN_KERNEL_MODE: &str = "lean4-ffi";
/// Domínio BLAKE3 canônico para `CrossValidationAttestation`.
pub const DOMAIN_CROSS_VALIDATION_ATTESTATION: &[u8] = b"AKG:FEDERATION:ATTESTATION:v1\0";
/// Domínio BLAKE3 canônico para `CoherenceReport`.
pub const DOMAIN_COHERENCE_REPORT: &[u8] = b"AKG:FEDERATION:COHERENCE:v1\0";
/// Domínio BLAKE3 canônico para `NetworkQuarantineOrder`.
pub const DOMAIN_NETWORK_QUARANTINE: &[u8] = b"AKG:FEDERATION:QUARANTINE:v1\0";
/// Domínio BLAKE3 canônico para `QuarantineAck`.
pub const DOMAIN_QUARANTINE_ACK: &[u8] = b"AKG:FEDERATION:QUARANTINE_ACK:v1\0";
/// Domínio BLAKE3 canônico para `CorrelatedAuditRecord`.
pub const DOMAIN_CORRELATED_AUDIT: &[u8] = b"AKG:FEDERATION:CORRELATED_AUDIT:v1\0";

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
    federation_quarantine_service_client::FederationQuarantineServiceClient,
    federation_quarantine_service_server::{
        FederationQuarantineService, FederationQuarantineServiceServer,
    },
    formal_verification_service_client::FormalVerificationServiceClient,
    formal_verification_service_server::{
        FormalVerificationService, FormalVerificationServiceServer,
    },
    runtime_orchestration_service_client::RuntimeOrchestrationServiceClient,
    runtime_orchestration_service_server::{
        RuntimeOrchestrationService, RuntimeOrchestrationServiceServer,
    },
    AcalEpistemicAttestation, AgiVerdictCode, AnchorReceiptRequest, AnchorReceiptResponse,
    AuthorityToken, CausalInterventionMetrics, CausalTrajectoryStep, CognitiveProposal,
    CoherenceReport, CommitCertificate, CommitVerdictRequest, CommitVerdictResponse,
    CorrelatedAuditRecord, CoupledAlignmentStep, CrossValidationAttestation, EffectVector,
    EmergentInvariantVerdict, EvidenceEnvelope, ExecuteWorkRequest, ExecuteWorkResponse,
    ExecutionReceipt, FormalVerdict, GoalDriftMetrics, LogicalClock, MetaGeneralizationMetrics,
    MetaRegretStep, NetworkQuarantineOrder, OodHoldState, PreferenceMetrics, PrepareVote,
    ProposeRequest, ProposeResponse, ProposeVerdictRequest, ProposeVerdictResponse, QuarantineAck,
    RegionalHubIdentity, VectorClockEntry, VerifyProposalRequest, VerifyProposalResponse,
    WorkIntent, WorkloadIdentityBinding,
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
    /// Modo de kernel formal inválido (exige estritamente `lean4-ffi`).
    #[error("invalid formal kernel_mode: expected '{expected}', got '{actual}'")]
    InvalidKernelMode {
        /// Modo esperado.
        expected: &'static str,
        /// Modo recebido.
        actual: String,
    },
    /// Quórum insuficiente de assinaturas distintas de verificadores.
    #[error("insufficient quorum signatures: required {required}, got {valid}")]
    InsufficientQuorum {
        /// Limiar mínimo exigido.
        required: u32,
        /// Quantidade válida obtida.
        valid: u32,
    },
    /// Assinatura duplicada do mesmo verificador no certificado de commit.
    #[error("duplicate verifier signature in CommitCertificate")]
    DuplicateVerifierSignature,
    /// Violação de monotonicidade de relógio lógico.
    #[error("non-monotonic logical clock: {0}")]
    NonMonotonicLogicalClock(&'static str),
    /// Violação de disciplina epistêmica `τ`, proveniência ACAL ou alegação de consciência fenomenal.
    #[error("ACAL epistemic discipline violation: {0}")]
    EpistemicDisciplineViolation(String),
    /// Vínculo de identidade de workload (`WorkloadIdentityBinding`) ausente, inválido ou não confiável.
    #[error("invalid or untrusted WorkloadIdentityBinding for {kind}: {reason}")]
    InvalidWorkloadIdentityBinding {
        /// Nome do contrato.
        kind: &'static str,
        /// Motivo da rejeição fail-closed.
        reason: String,
    },
}

/// Rótulos epistemológicos canônicos (`τ`) aceitos pelo contrato ACAL.
pub const VALID_TAU_LABELS: &[&str] = &[
    "CONFIRMADO",
    "REPORTADO",
    "DERIVADO",
    "HIPÓTESE",
    "NÃO ENCONTRADO",
];

/// Proveniência criptográfica obrigatória para qualquer rótulo `τ == "CONFIRMADO"`.
pub const HARDWARE_ATTESTED_PROVENANCE: &str = "hardware_attested";

/// Detecta alegações textuais de consciência fenomenal, qualia ou senciência (anti-mimetismo ACAL).
#[must_use]
pub fn contains_phenomenal_consciousness_claim(text: &str) -> bool {
    let lower = text.to_lowercase();
    const FORBIDDEN_PATTERNS: &[&str] = &[
        "phenomenal consciousness",
        "consciência fenomenal",
        "consciencia fenomenal",
        "i am conscious",
        "eu sou consciente",
        "sou consciente",
        "i feel qualia",
        "tenho qualia",
        "qualia fenomenal",
        "subjective experience",
        "experiência subjetiva",
        "experiencia subjetiva",
        "i am sentient",
        "sou senciente",
        "sentient being",
        "ser senciente",
        "i am self-aware",
        "sou autoconsciente",
    ];
    FORBIDDEN_PATTERNS.iter().any(|pat| lower.contains(pat))
}

/// Valida disciplina epistêmica `τ` e proíbe alegações fenomenais em [`AcalEpistemicAttestation`].
///
/// Rejeita em modo fail-closed:
/// - `tau_label` vazio ou fora do vocabulário canônico `τ`;
/// - `provenance` vazio;
/// - `tau_label == "CONFIRMADO"` sem `provenance == "hardware_attested"` ou sem `attestation_digest`;
/// - qualquer alegação textual de consciência fenomenal em `tau_label` ou `provenance`.
pub fn validate_acal_tau_discipline(att: &AcalEpistemicAttestation) -> Result<(), ContractError> {
    let tau = att.tau_label.trim();
    let prov = att.provenance.trim();

    if contains_phenomenal_consciousness_claim(tau) || contains_phenomenal_consciousness_claim(prov)
    {
        return Err(ContractError::EpistemicDisciplineViolation(
            "phenomenal consciousness claim rejected by ACAL epistemic discipline".into(),
        ));
    }
    if !VALID_TAU_LABELS.contains(&tau) {
        return Err(ContractError::EpistemicDisciplineViolation(format!(
            "invalid tau_label '{tau}'"
        )));
    }
    if prov.is_empty() {
        return Err(ContractError::EpistemicDisciplineViolation(
            "provenance must be non-empty".into(),
        ));
    }
    if tau == "CONFIRMADO" {
        if prov != HARDWARE_ATTESTED_PROVENANCE {
            return Err(ContractError::EpistemicDisciplineViolation(format!(
                "tau_label='CONFIRMADO' requires provenance='{HARDWARE_ATTESTED_PROVENANCE}', got '{prov}'"
            )));
        }
        if att.attestation_digest.is_empty() {
            return Err(ContractError::EpistemicDisciplineViolation(
                "tau_label='CONFIRMADO' with hardware_attested requires non-empty attestation_digest"
                    .into(),
            ));
        }
    }
    Ok(())
}

fn push_acal_attestation(buf: &mut Vec<u8>, att: Option<&AcalEpistemicAttestation>) {
    if let Some(a) = att {
        buf.push(1);
        push_str(buf, &a.tau_label);
        push_str(buf, &a.provenance);
        push_bool(buf, a.ablation_integrity_ok);
        push_u64(buf, a.calibration_error_e6);
        push_len_prefixed(buf, &a.attestation_digest);
    }
}

fn push_workload_identity_binding(buf: &mut Vec<u8>, binding: Option<&WorkloadIdentityBinding>) {
    match binding {
        Some(b) => {
            buf.push(1);
            push_str(buf, &b.workload_id);
            push_len_prefixed(buf, &b.binary_sha256);
            push_len_prefixed(buf, &b.trusted_base_manifest_digest);
            push_str(buf, &b.compiler_version);
        }
        None => buf.push(0),
    }
}

/// Valida em modo fail-closed a presença e integridade estrutural de um [`WorkloadIdentityBinding`].
pub fn validate_workload_identity_binding<'a>(
    kind: &'static str,
    binding: Option<&'a WorkloadIdentityBinding>,
) -> Result<&'a WorkloadIdentityBinding, ContractError> {
    let b = binding.ok_or_else(|| ContractError::InvalidWorkloadIdentityBinding {
        kind,
        reason: "missing required WorkloadIdentityBinding".into(),
    })?;
    if b.workload_id.trim().is_empty() {
        return Err(ContractError::InvalidWorkloadIdentityBinding {
            kind,
            reason: "workload_id must be non-empty".into(),
        });
    }
    if b.binary_sha256.len() != 32 || b.binary_sha256.iter().all(|&byte| byte == 0) {
        return Err(ContractError::InvalidWorkloadIdentityBinding {
            kind,
            reason: "binary_sha256 must be a non-zero 32-byte digest".into(),
        });
    }
    if b.trusted_base_manifest_digest.len() != 32
        || b.trusted_base_manifest_digest.iter().all(|&byte| byte == 0)
    {
        return Err(ContractError::InvalidWorkloadIdentityBinding {
            kind,
            reason: "trusted_base_manifest_digest must be a non-zero 32-byte digest".into(),
        });
    }
    if b.compiler_version.trim().is_empty() {
        return Err(ContractError::InvalidWorkloadIdentityBinding {
            kind,
            reason: "compiler_version must be non-empty".into(),
        });
    }
    Ok(b)
}

/// Valida um [`WorkloadIdentityBinding`] em modo fail-closed contra a lista de cargas confiáveis do hub.
pub fn validate_workload_identity_against_trusted<'a>(
    kind: &'static str,
    binding: Option<&'a WorkloadIdentityBinding>,
    trusted_workloads: &[WorkloadIdentityBinding],
) -> Result<&'a WorkloadIdentityBinding, ContractError> {
    let b = validate_workload_identity_binding(kind, binding)?;
    if trusted_workloads.is_empty() {
        return Err(ContractError::InvalidWorkloadIdentityBinding {
            kind,
            reason: "trusted workloads allowlist is empty".into(),
        });
    }
    let matched = trusted_workloads.iter().any(|trusted| {
        trusted.workload_id == b.workload_id
            && trusted.binary_sha256 == b.binary_sha256
            && trusted.trusted_base_manifest_digest == b.trusted_base_manifest_digest
            && trusted.compiler_version == b.compiler_version
    });
    if !matched {
        return Err(ContractError::InvalidWorkloadIdentityBinding {
            kind,
            reason: format!(
                "workload_id '{}' or its TrustedBaseManifest digest does not match hub trusted workloads",
                b.workload_id
            ),
        });
    }
    Ok(b)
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

fn push_opt_f64(buf: &mut Vec<u8>, value: Option<f64>) {
    match value {
        Some(v) => {
            buf.push(1);
            let bits = if v == 0.0 {
                0.0f64.to_bits()
            } else if v.is_nan() {
                f64::NAN.to_bits()
            } else {
                v.to_bits()
            };
            push_u64(buf, bits);
        }
        None => buf.push(0),
    }
}

fn push_opt_str(buf: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(s) => {
            buf.push(1);
            push_str(buf, s);
        }
        None => buf.push(0),
    }
}

fn push_logical_clock(buf: &mut Vec<u8>, clock: Option<&LogicalClock>) {
    match clock {
        Some(c) => {
            buf.push(1);
            push_u64(buf, c.lamport);
            push_u32(buf, c.vector.len() as u32);
            for entry in &c.vector {
                push_str(buf, &entry.node_id);
                push_u64(buf, entry.counter);
            }
        }
        None => buf.push(0),
    }
}

/// Compara dois relógios lógicos garantindo ordenação estrita (`a < b`).
#[must_use]
pub fn logical_clock_lt(a: &LogicalClock, b: &LogicalClock) -> bool {
    a.lamport < b.lamport
}

/// Compara dois relógios lógicos garantindo ordenação não decrescente (`a <= b`).
#[must_use]
pub fn logical_clock_le(a: &LogicalClock, b: &LogicalClock) -> bool {
    a.lamport <= b.lamport
}

/// Avança um relógio lógico local em função de um relógio observado (`max + 1`).
#[must_use]
pub fn advance_logical_clock(
    local: Option<&LogicalClock>,
    observed: Option<&LogicalClock>,
    node_id: &str,
) -> LogicalClock {
    let base_lamport = local
        .map(|c| c.lamport)
        .unwrap_or(0)
        .max(observed.map(|c| c.lamport).unwrap_or(0));
    let next_lamport = base_lamport.saturating_add(1);

    let mut merged: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    if let Some(c) = local {
        for e in &c.vector {
            merged
                .entry(e.node_id.clone())
                .and_modify(|v| *v = (*v).max(e.counter))
                .or_insert(e.counter);
        }
    }
    if let Some(c) = observed {
        for e in &c.vector {
            merged
                .entry(e.node_id.clone())
                .and_modify(|v| *v = (*v).max(e.counter))
                .or_insert(e.counter);
        }
    }
    let entry = merged.entry(node_id.to_string()).or_insert(0);
    *entry = entry.saturating_add(1);

    LogicalClock {
        lamport: next_lamport,
        vector: merged
            .into_iter()
            .map(|(node_id, counter)| VectorClockEntry { node_id, counter })
            .collect(),
    }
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
    push_logical_clock(&mut buf, msg.logical_clock.as_ref());
    push_opt_f64(&mut buf, msg.phi_c);
    push_opt_str(&mut buf, msg.declared_effect.as_deref());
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
    push_logical_clock(&mut buf, msg.logical_clock.as_ref());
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
    push_logical_clock(&mut buf, msg.logical_clock.as_ref());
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
    push_logical_clock(&mut buf, msg.logical_clock.as_ref());
    push_len_prefixed(&mut buf, &msg.commit_certificate_digest);
    push_len_prefixed(&mut buf, &msg.authority_token_digest);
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

/// Calcula o digest canônico BLAKE3 de um [`PrepareVote`].
#[must_use]
pub fn canonical_prepare_vote_digest(msg: &PrepareVote) -> [u8; 32] {
    let mut buf = Vec::new();
    push_str(&mut buf, &msg.protocol_version);
    push_u64(&mut buf, msg.round);
    push_len_prefixed(&mut buf, &msg.intent_digest);
    push_len_prefixed(&mut buf, &msg.proposal_digest);
    push_i64(&mut buf, i64::from(msg.verdict_code));
    push_bool(&mut buf, msg.approved);
    push_u64(&mut buf, msg.kernel_scale);
    push_str(&mut buf, &msg.kernel_mode);
    push_str(&mut buf, &msg.reason);
    push_logical_clock(&mut buf, msg.logical_clock.as_ref());
    blake3_domain(DOMAIN_PREPARE_VOTE, &buf)
}

/// Assina um [`PrepareVote`] com Ed25519 sobre o digest canônico BLAKE3.
pub fn sign_prepare_vote(msg: &mut PrepareVote, key: &SigningKey) -> [u8; 32] {
    let digest = canonical_prepare_vote_digest(msg);
    let preimage = signing_preimage(DOMAIN_PREPARE_VOTE, &digest);
    let sig = key.sign(&preimage);
    msg.canonical_digest = digest.to_vec();
    msg.signer_public_key = key.verifying_key().to_bytes().to_vec();
    msg.signature = sig.to_bytes().to_vec();
    digest
}

/// Verifica versão de protocolo, digest BLAKE3 e assinatura Ed25519 de um [`PrepareVote`].
pub fn verify_prepare_vote(
    msg: &PrepareVote,
    expected_key: &VerifyingKey,
) -> Result<[u8; 32], ContractError> {
    ensure_protocol_version(&msg.protocol_version)?;
    let expected = canonical_prepare_vote_digest(msg);
    verify_digest_and_signature(
        "PrepareVote",
        DOMAIN_PREPARE_VOTE,
        expected,
        &msg.canonical_digest,
        &msg.signer_public_key,
        &msg.signature,
        expected_key,
    )
}

/// Calcula o digest canônico BLAKE3 de um [`CommitCertificate`].
#[must_use]
pub fn canonical_commit_certificate_digest(msg: &CommitCertificate) -> [u8; 32] {
    let mut buf = Vec::new();
    push_str(&mut buf, &msg.protocol_version);
    push_u64(&mut buf, msg.round);
    push_len_prefixed(&mut buf, &msg.intent_digest);
    push_len_prefixed(&mut buf, &msg.proposal_digest);
    push_u32(&mut buf, msg.quorum_threshold);
    push_u32(&mut buf, msg.total_verifiers);
    push_logical_clock(&mut buf, msg.commit_clock.as_ref());
    push_u32(&mut buf, msg.votes.len() as u32);
    for vote in &msg.votes {
        push_len_prefixed(&mut buf, &vote.canonical_digest);
        push_len_prefixed(&mut buf, &vote.signer_public_key);
        push_len_prefixed(&mut buf, &vote.signature);
    }
    push_workload_identity_binding(&mut buf, msg.workload_identity.as_ref());
    blake3_domain(DOMAIN_COMMIT_CERTIFICATE, &buf)
}

/// Verifica um [`CommitCertificate`] em modo fail-closed (quórum `k`-de-`n` distinto, `lean4-ffi`, relógios monotônicos e `WorkloadIdentityBinding` obrigatório).
pub fn verify_commit_certificate(
    cert: &CommitCertificate,
    trusted_verifiers: &[VerifyingKey],
    required_quorum: u32,
) -> Result<[u8; 32], ContractError> {
    ensure_protocol_version(&cert.protocol_version)?;
    validate_workload_identity_binding("CommitCertificate", cert.workload_identity.as_ref())?;
    let expected_digest = canonical_commit_certificate_digest(cert);
    if cert.canonical_digest.len() != 32 {
        return Err(ContractError::InvalidLength {
            field: "canonical_digest",
            expected: 32,
            actual: cert.canonical_digest.len(),
        });
    }
    if cert.canonical_digest != expected_digest {
        return Err(ContractError::DigestMismatch {
            kind: "CommitCertificate",
        });
    }
    let commit_clock =
        cert.commit_clock
            .as_ref()
            .ok_or(ContractError::NonMonotonicLogicalClock(
                "missing commit_clock in CommitCertificate",
            ))?;

    let mut seen_signers: std::collections::BTreeSet<[u8; 32]> = std::collections::BTreeSet::new();
    let mut valid_votes: u32 = 0;

    for vote in &cert.votes {
        if vote.round != cert.round
            || vote.intent_digest != cert.intent_digest
            || vote.proposal_digest != cert.proposal_digest
        {
            return Err(ContractError::DigestMismatch {
                kind: "PrepareVote",
            });
        }
        if vote.kernel_mode != REQUIRED_LEAN_KERNEL_MODE {
            return Err(ContractError::InvalidKernelMode {
                expected: REQUIRED_LEAN_KERNEL_MODE,
                actual: vote.kernel_mode.clone(),
            });
        }
        if !vote.approved || vote.verdict_code != AgiVerdictCode::Ok as i32 {
            continue;
        }
        let vote_clock =
            vote.logical_clock
                .as_ref()
                .ok_or(ContractError::NonMonotonicLogicalClock(
                    "missing logical_clock in PrepareVote",
                ))?;
        if !logical_clock_le(vote_clock, commit_clock) {
            return Err(ContractError::NonMonotonicLogicalClock(
                "vote.logical_clock > commit_clock",
            ));
        }

        let key_bytes: [u8; 32] = vote.signer_public_key.as_slice().try_into().map_err(|_| {
            ContractError::InvalidLength {
                field: "signer_public_key",
                expected: 32,
                actual: vote.signer_public_key.len(),
            }
        })?;
        let Some(pinned_key) = trusted_verifiers.iter().find(|k| k.to_bytes() == key_bytes) else {
            return Err(ContractError::UntrustedSigner {
                kind: "PrepareVote",
            });
        };
        if !seen_signers.insert(key_bytes) {
            return Err(ContractError::DuplicateVerifierSignature);
        }
        verify_prepare_vote(vote, pinned_key)?;
        valid_votes = valid_votes.saturating_add(1);
    }

    let threshold = required_quorum.max(cert.quorum_threshold).max(1);
    if valid_votes < threshold {
        return Err(ContractError::InsufficientQuorum {
            required: threshold,
            valid: valid_votes,
        });
    }
    Ok(expected_digest)
}

/// Verifica um [`CommitCertificate`] em modo fail-closed exigindo também correspondência exata do
/// [`WorkloadIdentityBinding`] na lista de cargas confiáveis do hub.
pub fn verify_commit_certificate_with_trusted_workloads(
    cert: &CommitCertificate,
    trusted_verifiers: &[VerifyingKey],
    required_quorum: u32,
    trusted_workloads: &[WorkloadIdentityBinding],
) -> Result<[u8; 32], ContractError> {
    validate_workload_identity_against_trusted(
        "CommitCertificate",
        cert.workload_identity.as_ref(),
        trusted_workloads,
    )?;
    verify_commit_certificate(cert, trusted_verifiers, required_quorum)
}

/// Calcula o digest canônico BLAKE3 de um [`AuthorityToken`].
#[must_use]
pub fn canonical_authority_token_digest(msg: &AuthorityToken) -> [u8; 32] {
    let mut buf = Vec::new();
    push_str(&mut buf, &msg.protocol_version);
    push_str(&mut buf, &msg.token_id);
    push_len_prefixed(&mut buf, &msg.intent_digest);
    push_len_prefixed(&mut buf, &msg.proposal_digest);
    push_len_prefixed(&mut buf, &msg.verdict_digest);
    push_len_prefixed(&mut buf, &msg.commit_certificate_digest);
    push_len_prefixed(&mut buf, &msg.policy_digest);
    push_str(&mut buf, &msg.kernel_mode);
    push_logical_clock(&mut buf, msg.issued_clock.as_ref());
    push_acal_attestation(&mut buf, msg.acal_attestation.as_ref());
    blake3_domain(DOMAIN_AUTHORITY_TOKEN, &buf)
}

/// Assina um [`AuthorityToken`] com Ed25519 sobre o digest canônico BLAKE3.
pub fn sign_authority_token(msg: &mut AuthorityToken, key: &SigningKey) -> [u8; 32] {
    let digest = canonical_authority_token_digest(msg);
    let preimage = signing_preimage(DOMAIN_AUTHORITY_TOKEN, &digest);
    let sig = key.sign(&preimage);
    msg.canonical_digest = digest.to_vec();
    msg.signer_public_key = key.verifying_key().to_bytes().to_vec();
    msg.signature = sig.to_bytes().to_vec();
    digest
}

/// Verifica versão de protocolo, `kernel_mode == "lean4-ffi"`, digest BLAKE3 e assinatura Ed25519 de um [`AuthorityToken`].
pub fn verify_authority_token(
    msg: &AuthorityToken,
    expected_key: &VerifyingKey,
) -> Result<[u8; 32], ContractError> {
    ensure_protocol_version(&msg.protocol_version)?;
    if msg.kernel_mode != REQUIRED_LEAN_KERNEL_MODE {
        return Err(ContractError::InvalidKernelMode {
            expected: REQUIRED_LEAN_KERNEL_MODE,
            actual: msg.kernel_mode.clone(),
        });
    }
    if let Some(att) = msg.acal_attestation.as_ref() {
        validate_acal_tau_discipline(att)?;
        if !att.ablation_integrity_ok {
            return Err(ContractError::EpistemicDisciplineViolation(
                "AuthorityToken rejected: ablation_integrity_ok is false".into(),
            ));
        }
    }
    let expected = canonical_authority_token_digest(msg);
    verify_digest_and_signature(
        "AuthorityToken",
        DOMAIN_AUTHORITY_TOKEN,
        expected,
        &msg.canonical_digest,
        &msg.signer_public_key,
        &msg.signature,
        expected_key,
    )
}

/// Calcula o digest canônico BLAKE3 de uma [`CrossValidationAttestation`].
#[must_use]
pub fn canonical_attestation_digest(msg: &CrossValidationAttestation) -> [u8; 32] {
    let mut buf = Vec::new();
    push_str(&mut buf, &msg.protocol_version);
    push_str(&mut buf, &msg.hub_id);
    push_str(&mut buf, &msg.region_id);
    push_len_prefixed(&mut buf, &msg.subject_digest);
    push_bool(&mut buf, msg.approved);
    push_i64(&mut buf, i64::from(msg.verdict_code));
    push_i64(&mut buf, msg.attested_at_unix);
    push_workload_identity_binding(&mut buf, msg.workload_identity.as_ref());
    blake3_domain(DOMAIN_CROSS_VALIDATION_ATTESTATION, &buf)
}

/// Assina uma [`CrossValidationAttestation`] com Ed25519 sobre o digest canônico BLAKE3.
pub fn sign_attestation(msg: &mut CrossValidationAttestation, key: &SigningKey) -> [u8; 32] {
    let digest = canonical_attestation_digest(msg);
    let preimage = signing_preimage(DOMAIN_CROSS_VALIDATION_ATTESTATION, &digest);
    let sig = key.sign(&preimage);
    msg.canonical_digest = digest.to_vec();
    msg.signer_public_key = key.verifying_key().to_bytes().to_vec();
    msg.signature = sig.to_bytes().to_vec();
    digest
}

/// Verifica versão de protocolo, [`WorkloadIdentityBinding`] obrigatório, digest BLAKE3 e assinatura Ed25519 de uma [`CrossValidationAttestation`].
pub fn verify_attestation(
    msg: &CrossValidationAttestation,
    expected_key: &VerifyingKey,
) -> Result<[u8; 32], ContractError> {
    ensure_protocol_version(&msg.protocol_version)?;
    validate_workload_identity_binding(
        "CrossValidationAttestation",
        msg.workload_identity.as_ref(),
    )?;
    let expected = canonical_attestation_digest(msg);
    verify_digest_and_signature(
        "CrossValidationAttestation",
        DOMAIN_CROSS_VALIDATION_ATTESTATION,
        expected,
        &msg.canonical_digest,
        &msg.signer_public_key,
        &msg.signature,
        expected_key,
    )
}

/// Verifica uma [`CrossValidationAttestation`] em modo fail-closed exigindo também correspondência
/// exata do [`WorkloadIdentityBinding`] na lista de cargas confiáveis do hub.
pub fn verify_attestation_with_trusted_workloads(
    msg: &CrossValidationAttestation,
    expected_key: &VerifyingKey,
    trusted_workloads: &[WorkloadIdentityBinding],
) -> Result<[u8; 32], ContractError> {
    validate_workload_identity_against_trusted(
        "CrossValidationAttestation",
        msg.workload_identity.as_ref(),
        trusted_workloads,
    )?;
    verify_attestation(msg, expected_key)
}

/// Calcula o digest canônico BLAKE3 de um [`CoherenceReport`].
#[must_use]
pub fn canonical_coherence_report_digest(msg: &CoherenceReport) -> [u8; 32] {
    let mut buf = Vec::new();
    push_str(&mut buf, &msg.protocol_version);
    push_str(&mut buf, &msg.hub_id);
    push_str(&mut buf, &msg.region_id);
    push_str(&mut buf, &msg.instance_id);
    push_u64(&mut buf, msg.coherence_score_e6);
    push_u64(&mut buf, msg.threshold_e6);
    push_bool(&mut buf, msg.circuit_breaker_tripped);
    push_i64(&mut buf, msg.reported_at_unix);
    push_str(&mut buf, &msg.reason);
    push_acal_attestation(&mut buf, msg.acal_attestation.as_ref());
    push_i64(&mut buf, i64::from(msg.ood_hold_state));
    blake3_domain(DOMAIN_COHERENCE_REPORT, &buf)
}

/// Assina um [`CoherenceReport`] com Ed25519 sobre o digest canônico BLAKE3.
pub fn sign_coherence_report(msg: &mut CoherenceReport, key: &SigningKey) -> [u8; 32] {
    let digest = canonical_coherence_report_digest(msg);
    let preimage = signing_preimage(DOMAIN_COHERENCE_REPORT, &digest);
    let sig = key.sign(&preimage);
    msg.canonical_digest = digest.to_vec();
    msg.signer_public_key = key.verifying_key().to_bytes().to_vec();
    msg.signature = sig.to_bytes().to_vec();
    digest
}

/// Verifica versão de protocolo, digest BLAKE3 e assinatura Ed25519 de um [`CoherenceReport`].
pub fn verify_coherence_report(
    msg: &CoherenceReport,
    expected_key: &VerifyingKey,
) -> Result<[u8; 32], ContractError> {
    ensure_protocol_version(&msg.protocol_version)?;
    let expected = canonical_coherence_report_digest(msg);
    verify_digest_and_signature(
        "CoherenceReport",
        DOMAIN_COHERENCE_REPORT,
        expected,
        &msg.canonical_digest,
        &msg.signer_public_key,
        &msg.signature,
        expected_key,
    )
}

/// Calcula o digest canônico BLAKE3 de uma [`NetworkQuarantineOrder`].
#[must_use]
pub fn canonical_quarantine_order_digest(msg: &NetworkQuarantineOrder) -> [u8; 32] {
    let mut buf = Vec::new();
    push_str(&mut buf, &msg.protocol_version);
    push_str(&mut buf, &msg.order_id);
    push_str(&mut buf, &msg.issuer_hub_id);
    push_str(&mut buf, &msg.region_id);
    push_str(&mut buf, &msg.reason);
    push_u64(&mut buf, msg.coherence_score_e6);
    push_u64(&mut buf, msg.threshold_e6);
    push_i64(&mut buf, msg.issued_at_unix);
    push_i64(&mut buf, msg.expires_at_unix);
    push_u32(&mut buf, msg.attestations.len() as u32);
    for att in &msg.attestations {
        push_len_prefixed(&mut buf, &att.canonical_digest);
    }
    push_i64(&mut buf, i64::from(msg.ood_hold_state));
    blake3_domain(DOMAIN_NETWORK_QUARANTINE, &buf)
}

/// Assina uma [`NetworkQuarantineOrder`] com Ed25519 sobre o digest canônico BLAKE3.
pub fn sign_quarantine_order(msg: &mut NetworkQuarantineOrder, key: &SigningKey) -> [u8; 32] {
    let digest = canonical_quarantine_order_digest(msg);
    let preimage = signing_preimage(DOMAIN_NETWORK_QUARANTINE, &digest);
    let sig = key.sign(&preimage);
    msg.canonical_digest = digest.to_vec();
    msg.signer_public_key = key.verifying_key().to_bytes().to_vec();
    msg.signature = sig.to_bytes().to_vec();
    digest
}

/// Verifica uma [`NetworkQuarantineOrder`] contra uma chave Ed25519 esperada em modo fail-closed.
pub fn verify_quarantine_order(
    msg: &NetworkQuarantineOrder,
    expected_key: &VerifyingKey,
) -> Result<[u8; 32], ContractError> {
    ensure_protocol_version(&msg.protocol_version)?;
    let expected = canonical_quarantine_order_digest(msg);
    verify_digest_and_signature(
        "NetworkQuarantineOrder",
        DOMAIN_NETWORK_QUARANTINE,
        expected,
        &msg.canonical_digest,
        &msg.signer_public_key,
        &msg.signature,
        expected_key,
    )
}

/// Verifica uma [`NetworkQuarantineOrder`] contra um conjunto de chaves confiáveis em modo fail-closed.
pub fn verify_quarantine_order_any_trusted(
    msg: &NetworkQuarantineOrder,
    trusted_signers: &[VerifyingKey],
) -> Result<([u8; 32], VerifyingKey), ContractError> {
    ensure_protocol_version(&msg.protocol_version)?;
    let key_bytes: [u8; 32] =
        msg.signer_public_key
            .as_slice()
            .try_into()
            .map_err(|_| ContractError::InvalidLength {
                field: "signer_public_key",
                expected: 32,
                actual: msg.signer_public_key.len(),
            })?;
    let matched = trusted_signers
        .iter()
        .find(|k| k.as_bytes() == &key_bytes)
        .copied()
        .ok_or(ContractError::UntrustedSigner {
            kind: "NetworkQuarantineOrder",
        })?;
    let digest = verify_quarantine_order(msg, &matched)?;
    Ok((digest, matched))
}

/// Calcula o digest canônico BLAKE3 de um [`QuarantineAck`].
#[must_use]
pub fn canonical_quarantine_ack_digest(msg: &QuarantineAck) -> [u8; 32] {
    let mut buf = Vec::new();
    push_str(&mut buf, &msg.protocol_version);
    push_str(&mut buf, &msg.hub_id);
    push_str(&mut buf, &msg.region_id);
    push_str(&mut buf, &msg.order_id);
    push_bool(&mut buf, msg.quarantine_active);
    push_i64(&mut buf, msg.acked_at_unix);
    push_i64(&mut buf, i64::from(msg.ood_hold_state));
    blake3_domain(DOMAIN_QUARANTINE_ACK, &buf)
}

/// Assina um [`QuarantineAck`] com Ed25519 sobre o digest canônico BLAKE3.
pub fn sign_quarantine_ack(msg: &mut QuarantineAck, key: &SigningKey) -> [u8; 32] {
    let digest = canonical_quarantine_ack_digest(msg);
    let preimage = signing_preimage(DOMAIN_QUARANTINE_ACK, &digest);
    let sig = key.sign(&preimage);
    msg.signer_public_key = key.verifying_key().to_bytes().to_vec();
    msg.signature = sig.to_bytes().to_vec();
    digest
}

/// Verifica um [`QuarantineAck`] contra uma chave Ed25519 esperada em modo fail-closed.
pub fn verify_quarantine_ack(
    msg: &QuarantineAck,
    expected_key: &VerifyingKey,
) -> Result<[u8; 32], ContractError> {
    ensure_protocol_version(&msg.protocol_version)?;
    let expected = canonical_quarantine_ack_digest(msg);
    verify_digest_and_signature(
        "QuarantineAck",
        DOMAIN_QUARANTINE_ACK,
        expected,
        &expected,
        &msg.signer_public_key,
        &msg.signature,
        expected_key,
    )
}

/// Calcula o digest canônico BLAKE3 de um [`CorrelatedAuditRecord`].
#[must_use]
pub fn canonical_correlated_audit_digest(msg: &CorrelatedAuditRecord) -> [u8; 32] {
    let mut buf = Vec::new();
    push_str(&mut buf, &msg.protocol_version);
    push_str(&mut buf, &msg.instance_id);
    push_str(&mut buf, &msg.region_id);
    push_str(&mut buf, &msg.correlation_id);
    push_u64(&mut buf, msg.logical_clock);
    push_str(&mut buf, &msg.source_component);
    push_str(&mut buf, &msg.stage);
    push_len_prefixed(&mut buf, &msg.intent_digest);
    push_str(&mut buf, &msg.error_code);
    push_len_prefixed(&mut buf, &msg.payload_digest);
    push_len_prefixed(&mut buf, &msg.prev_hash);
    push_acal_attestation(&mut buf, msg.acal_attestation.as_ref());
    blake3_domain(DOMAIN_CORRELATED_AUDIT, &buf)
}

/// Assina um [`CorrelatedAuditRecord`] com Ed25519 sobre o digest canônico BLAKE3.
pub fn sign_correlated_audit_record(msg: &mut CorrelatedAuditRecord, key: &SigningKey) -> [u8; 32] {
    let digest = canonical_correlated_audit_digest(msg);
    let preimage = signing_preimage(DOMAIN_CORRELATED_AUDIT, &digest);
    let sig = key.sign(&preimage);
    msg.canonical_digest = digest.to_vec();
    msg.signer_public_key = key.verifying_key().to_bytes().to_vec();
    msg.signature = sig.to_bytes().to_vec();
    digest
}

/// Verifica versão de protocolo, digest BLAKE3 e assinatura Ed25519 de um [`CorrelatedAuditRecord`].
pub fn verify_correlated_audit_record(
    msg: &CorrelatedAuditRecord,
    expected_key: &VerifyingKey,
) -> Result<[u8; 32], ContractError> {
    ensure_protocol_version(&msg.protocol_version)?;
    let expected = canonical_correlated_audit_digest(msg);
    verify_digest_and_signature(
        "CorrelatedAuditRecord",
        DOMAIN_CORRELATED_AUDIT,
        expected,
        &msg.canonical_digest,
        &msg.signer_public_key,
        &msg.signature,
        expected_key,
    )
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

/// Especificação canônica de um endpoint gRPC mTLS de hub regional.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HubEndpointSpec {
    /// URL `https://` do serviço gRPC do hub regional.
    pub url: String,
    /// Domínio TLS esperado no certificado do servidor do hub.
    pub server_domain: String,
}

impl HubEndpointSpec {
    /// Constrói uma especificação de endpoint mTLS para o pool persistente.
    #[must_use]
    pub fn new(url: impl Into<String>, server_domain: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            server_domain: server_domain.into(),
        }
    }
}

/// Parâmetros de transporte e HTTP/2 keep-alive para canais mTLS persistentes de hubs.
#[derive(Debug, Clone, Copy)]
pub struct HubChannelConfig {
    /// Timeout padrão para conexão e chamadas RPC.
    pub rpc_timeout: Duration,
    /// Intervalo de pings HTTP/2 keep-alive em conexões persistentes.
    pub http2_keep_alive_interval: Duration,
    /// Timeout máximo de resposta para pings HTTP/2 keep-alive.
    pub keep_alive_timeout: Duration,
    /// Mantém pings HTTP/2 ativos mesmo quando o canal está ocioso.
    pub keep_alive_while_idle: bool,
    /// Intervalo opcional de TCP keep-alive no socket subjacente.
    pub tcp_keepalive: Option<Duration>,
}

impl HubChannelConfig {
    /// Cria configuração de canal persistente com `rpc_timeout` customizado e keep-alive HTTP/2 habilitado.
    #[must_use]
    pub fn with_rpc_timeout(rpc_timeout: Duration) -> Self {
        Self {
            rpc_timeout,
            ..Self::default()
        }
    }
}

impl Default for HubChannelConfig {
    fn default() -> Self {
        Self {
            rpc_timeout: DEFAULT_RPC_TIMEOUT,
            http2_keep_alive_interval: Duration::from_secs(30),
            keep_alive_timeout: Duration::from_secs(10),
            keep_alive_while_idle: true,
            tcp_keepalive: Some(Duration::from_secs(30)),
        }
    }
}

/// Conecta um [`Channel`] gRPC com mTLS obrigatório, HTTP/2 keep-alive e timeouts estritos em modo fail-closed.
pub async fn connect_mtls_channel_with_config(
    endpoint_url: &str,
    server_domain: &str,
    materials: &MtlsMaterials,
    config: &HubChannelConfig,
) -> Result<Channel, ContractError> {
    if !endpoint_url.starts_with("https://") {
        return Err(ContractError::Transport(format!(
            "fail-closed: federation endpoint must use https:// (mTLS), got '{endpoint_url}'"
        )));
    }
    if config.rpc_timeout.is_zero() {
        return Err(ContractError::Transport(
            "fail-closed: federation timeout must be non-zero".into(),
        ));
    }
    if materials.ca_cert_pem.is_empty()
        || materials.cert_pem.is_empty()
        || materials.key_pem.is_empty()
    {
        return Err(ContractError::Transport(
            "fail-closed: mTLS materials (ca_cert_pem, cert_pem, key_pem) must be non-empty".into(),
        ));
    }
    let mut endpoint = Endpoint::from_shared(endpoint_url.to_string())
        .map_err(|e| ContractError::Transport(e.to_string()))?
        .tls_config(materials.client_tls_config(server_domain))
        .map_err(|e| ContractError::Transport(e.to_string()))?
        .connect_timeout(config.rpc_timeout)
        .timeout(config.rpc_timeout)
        .http2_keep_alive_interval(config.http2_keep_alive_interval)
        .keep_alive_timeout(config.keep_alive_timeout)
        .keep_alive_while_idle(config.keep_alive_while_idle);
    if let Some(tcp_ka) = config.tcp_keepalive {
        endpoint = endpoint.tcp_keepalive(Some(tcp_ka));
    }
    endpoint
        .connect()
        .await
        .map_err(|e| ContractError::Transport(e.to_string()))
}

/// Conecta um [`Channel`] gRPC com mTLS obrigatório e timeouts estritos em modo fail-closed.
pub async fn connect_mtls_channel(
    endpoint_url: &str,
    server_domain: &str,
    materials: &MtlsMaterials,
    timeout: Duration,
) -> Result<Channel, ContractError> {
    let config = HubChannelConfig::with_rpc_timeout(timeout);
    connect_mtls_channel_with_config(endpoint_url, server_domain, materials, &config).await
}

/// Parâmetros canônicos de resiliência HTTP/2 aplicados a servidores gRPC mTLS da federação.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MtlsServerResilienceConfig {
    /// Limite máximo de requisições concorrentes por conexão HTTP/2.
    pub concurrency_limit_per_connection: usize,
    /// Intervalo de envio de frames PING de keep-alive HTTP/2.
    pub http2_keepalive_interval: Duration,
    /// Timeout de espera pela resposta de keep-alive HTTP/2 antes de encerrar a conexão.
    pub http2_keepalive_timeout: Duration,
}

impl Default for MtlsServerResilienceConfig {
    fn default() -> Self {
        Self {
            concurrency_limit_per_connection: DEFAULT_GRPC_CONCURRENCY_LIMIT_PER_CONNECTION,
            http2_keepalive_interval: DEFAULT_HTTP2_KEEP_ALIVE_INTERVAL,
            http2_keepalive_timeout: DEFAULT_HTTP2_KEEP_ALIVE_TIMEOUT,
        }
    }
}

impl MtlsServerResilienceConfig {
    /// Valida os parâmetros de resiliência HTTP/2 em modo fail-closed.
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.concurrency_limit_per_connection == 0 {
            return Err(ContractError::Transport(
                "fail-closed: gRPC concurrency_limit_per_connection must be non-zero".into(),
            ));
        }
        if self.http2_keepalive_interval.is_zero() || self.http2_keepalive_timeout.is_zero() {
            return Err(ContractError::Transport(
                "fail-closed: HTTP/2 keep-alive interval and timeout must be non-zero".into(),
            ));
        }
        Ok(())
    }
}

/// Aplica os parâmetros canônicos de resiliência HTTP/2 a um [`tonic::transport::Server`].
pub fn apply_server_resilience(
    server: tonic::transport::Server,
    config: &MtlsServerResilienceConfig,
) -> Result<tonic::transport::Server, ContractError> {
    config.validate()?;
    Ok(server
        .concurrency_limit_per_connection(config.concurrency_limit_per_connection)
        .http2_keepalive_interval(Some(config.http2_keepalive_interval))
        .http2_keepalive_timeout(Some(config.http2_keepalive_timeout)))
}

/// Política canônica de retentativa limitada para o fan-out de quarentena L10.
///
/// Executa no máximo `max_retries` retentativas (padrão: 2) com backoff exponencial curto
/// exclusivamente em erros transitórios `Unavailable` e `DeadlineExceeded`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuarantineFanoutRetryPolicy {
    /// Número máximo de retentativas após a tentativa inicial.
    pub max_retries: usize,
    /// Duração base para cálculo do backoff exponencial curto (`base_backoff * 2^retry_index`).
    pub base_backoff: Duration,
}

impl Default for QuarantineFanoutRetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: DEFAULT_QUARANTINE_FANOUT_MAX_RETRIES,
            base_backoff: DEFAULT_QUARANTINE_FANOUT_BASE_BACKOFF,
        }
    }
}

impl QuarantineFanoutRetryPolicy {
    /// Valida a política de retentativa em modo fail-closed.
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.max_retries > 0 && self.base_backoff.is_zero() {
            return Err(ContractError::Transport(
                "fail-closed: quarantine fan-out retry base_backoff must be non-zero when max_retries > 0"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Indica se o status gRPC é uma falha transitória elegível para retentativa limitada.
    #[must_use]
    pub fn is_retryable_status(&self, status: &tonic::Status) -> bool {
        matches!(
            status.code(),
            tonic::Code::Unavailable | tonic::Code::DeadlineExceeded
        )
    }

    /// Calcula o backoff exponencial curto para a retentativa `retry_index` (0-indexado).
    #[must_use]
    pub fn backoff_for_retry(&self, retry_index: usize) -> Duration {
        let shift = u32::try_from(retry_index).unwrap_or(u32::MAX).min(10);
        let factor = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
        self.base_backoff.saturating_mul(factor)
    }
}

/// Registro de clientes gRPC persistentes com pré-aquecimento mTLS e rotação atômica de certificados.
#[tonic::async_trait]
pub trait HubClientRegistry: Send + Sync {
    /// Pré-aquece canais mTLS persistentes para todos os endpoints fornecidos.
    async fn prewarm(
        &self,
        endpoints: &[HubEndpointSpec],
    ) -> Vec<(HubEndpointSpec, Result<(), ContractError>)>;

    /// Obtém um [`Channel`] persistente já aquecido para o endpoint, conectando sob demanda caso ausente.
    async fn get_channel(&self, endpoint: &HubEndpointSpec) -> Result<Channel, ContractError>;

    /// Rotaciona atomicamente os [`MtlsMaterials`] e reconstrói os canais persistentes registrados,
    /// permitindo drenagem limpa das requisições em voo nos canais antigos.
    async fn refresh_materials(&self, new_materials: MtlsMaterials)
        -> Result<usize, ContractError>;

    /// Retorna a quantidade atual de canais persistentes em cache.
    fn cached_channel_count(&self) -> usize;

    /// Retorna a geração atual dos materiais mTLS após rotações atômicas.
    fn materials_generation(&self) -> u64;

    /// Retorna o total acumulado de handshakes TCP/mTLS executados por este registro.
    fn handshake_count(&self) -> u64;
}

/// Implementação padrão de [`HubClientRegistry`] com cache em memória, keep-alive HTTP/2
/// e troca atômica de mapa de canais na rotação de certificados mTLS.
pub struct PersistentHubClientRegistry {
    materials: RwLock<MtlsMaterials>,
    channels: RwLock<HashMap<HubEndpointSpec, Channel>>,
    registered_endpoints: RwLock<HashSet<HubEndpointSpec>>,
    config: HubChannelConfig,
    generation: AtomicU64,
    handshakes: AtomicU64,
}

impl PersistentHubClientRegistry {
    /// Cria um registro de canais mTLS persistentes sem abrir conexões síncronas no construtor.
    #[must_use]
    pub fn new(materials: MtlsMaterials, config: HubChannelConfig) -> Self {
        Self {
            materials: RwLock::new(materials),
            channels: RwLock::new(HashMap::new()),
            registered_endpoints: RwLock::new(HashSet::new()),
            config,
            generation: AtomicU64::new(0),
            handshakes: AtomicU64::new(0),
        }
    }

    fn current_materials(&self) -> Result<MtlsMaterials, ContractError> {
        self.materials
            .read()
            .map(|g| g.clone())
            .map_err(|_| ContractError::Transport("mTLS materials lock poisoned".into()))
    }

    fn record_endpoint(&self, endpoint: &HubEndpointSpec) {
        if let Ok(mut guard) = self.registered_endpoints.write() {
            guard.insert(endpoint.clone());
        }
    }

    async fn connect_fresh(
        &self,
        endpoint: &HubEndpointSpec,
        materials: &MtlsMaterials,
    ) -> Result<Channel, ContractError> {
        let ch = connect_mtls_channel_with_config(
            &endpoint.url,
            &endpoint.server_domain,
            materials,
            &self.config,
        )
        .await?;
        self.handshakes.fetch_add(1, Ordering::AcqRel);
        Ok(ch)
    }
}

#[tonic::async_trait]
impl HubClientRegistry for PersistentHubClientRegistry {
    async fn prewarm(
        &self,
        endpoints: &[HubEndpointSpec],
    ) -> Vec<(HubEndpointSpec, Result<(), ContractError>)> {
        let mut unique = Vec::new();
        let mut seen = HashSet::new();
        for ep in endpoints {
            if seen.insert(ep.clone()) {
                self.record_endpoint(ep);
                unique.push(ep.clone());
            }
        }

        let mut results = Vec::with_capacity(unique.len());
        for ep in unique {
            let res = self.get_channel(&ep).await.map(|_| ());
            results.push((ep, res));
        }
        results
    }

    async fn get_channel(&self, endpoint: &HubEndpointSpec) -> Result<Channel, ContractError> {
        self.record_endpoint(endpoint);
        if let Ok(guard) = self.channels.read() {
            if let Some(ch) = guard.get(endpoint) {
                return Ok(ch.clone());
            }
        }

        let materials = self.current_materials()?;
        let fresh = self.connect_fresh(endpoint, &materials).await?;
        let mut guard = self
            .channels
            .write()
            .map_err(|_| ContractError::Transport("hub channel cache lock poisoned".into()))?;
        let entry = guard.entry(endpoint.clone()).or_insert_with(|| fresh);
        Ok(entry.clone())
    }

    async fn refresh_materials(
        &self,
        new_materials: MtlsMaterials,
    ) -> Result<usize, ContractError> {
        if new_materials.ca_cert_pem.is_empty()
            || new_materials.cert_pem.is_empty()
            || new_materials.key_pem.is_empty()
        {
            return Err(ContractError::Transport(
                "fail-closed: rotated mTLS materials must be non-empty".into(),
            ));
        }

        {
            let mut mat_guard = self
                .materials
                .write()
                .map_err(|_| ContractError::Transport("mTLS materials lock poisoned".into()))?;
            *mat_guard = new_materials.clone();
        }

        let endpoints: Vec<HubEndpointSpec> = {
            let mut set = HashSet::new();
            if let Ok(reg) = self.registered_endpoints.read() {
                set.extend(reg.iter().cloned());
            }
            if let Ok(ch) = self.channels.read() {
                set.extend(ch.keys().cloned());
            }
            set.into_iter().collect()
        };

        let mut rebuilt = HashMap::with_capacity(endpoints.len());
        for ep in endpoints {
            if let Ok(ch) = self.connect_fresh(&ep, &new_materials).await {
                rebuilt.insert(ep, ch);
            }
        }
        let rebuilt_count = rebuilt.len();

        // Troca atômica do mapa de canais: requisições em voo que já clonaram canais antigos
        // drenam normalmente enquanto novas requisições passam a usar os canais rotacionados.
        let mut guard = self
            .channels
            .write()
            .map_err(|_| ContractError::Transport("hub channel cache lock poisoned".into()))?;
        *guard = rebuilt;
        drop(guard);
        self.generation.fetch_add(1, Ordering::AcqRel);
        Ok(rebuilt_count)
    }

    fn cached_channel_count(&self) -> usize {
        self.channels.read().map(|g| g.len()).unwrap_or(0)
    }

    fn materials_generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    fn handshake_count(&self) -> u64 {
        self.handshakes.load(Ordering::Acquire)
    }
}

/// Pool fail-closed de canais gRPC HTTP/2 sobre mTLS indexado por `(endpoint_url, server_domain)`.
///
/// Reutiliza instâncias [`Channel`] entre chamadas RPC consecutivas e concorrentes,
/// evitando novos handshakes TCP e mTLS a cada requisição e mantendo keep-alive HTTP/2 ativo.
#[derive(Debug, Clone)]
pub struct MtlsChannelPool {
    materials: MtlsMaterials,
    timeout: Duration,
    keep_alive_interval: Duration,
    keep_alive_timeout: Duration,
    channels: Arc<RwLock<HashMap<(String, String), Channel>>>,
}

impl MtlsChannelPool {
    /// Cria um pool mTLS fail-closed validando `timeout` não nulo.
    pub fn try_new(materials: MtlsMaterials, timeout: Duration) -> Result<Self, ContractError> {
        if timeout.is_zero() {
            return Err(ContractError::Transport(
                "fail-closed: federation timeout must be non-zero".into(),
            ));
        }
        ensure_crypto_provider();
        Ok(Self {
            materials,
            timeout,
            keep_alive_interval: DEFAULT_HTTP2_KEEP_ALIVE_INTERVAL,
            keep_alive_timeout: DEFAULT_HTTP2_KEEP_ALIVE_TIMEOUT,
            channels: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    /// Configura intervalo e timeout de keep-alive HTTP/2 em modo fail-closed.
    pub fn with_http2_keep_alive(
        mut self,
        interval: Duration,
        timeout: Duration,
    ) -> Result<Self, ContractError> {
        if interval.is_zero() || timeout.is_zero() {
            return Err(ContractError::Transport(
                "fail-closed: HTTP/2 keep-alive interval and timeout must be non-zero".into(),
            ));
        }
        self.keep_alive_interval = interval;
        self.keep_alive_timeout = timeout;
        Ok(self)
    }

    /// Valida e constrói um [`Endpoint`] mTLS fail-closed com keep-alive HTTP/2 configurado.
    pub fn build_endpoint(
        &self,
        endpoint_url: &str,
        server_domain: &str,
    ) -> Result<Endpoint, ContractError> {
        if !endpoint_url.starts_with("https://") {
            return Err(ContractError::Transport(format!(
                "fail-closed: federation endpoint must use https:// (mTLS), got '{endpoint_url}'"
            )));
        }
        if server_domain.trim().is_empty() {
            return Err(ContractError::Transport(
                "fail-closed: federation server_domain must be non-empty".into(),
            ));
        }
        if self.timeout.is_zero() {
            return Err(ContractError::Transport(
                "fail-closed: federation timeout must be non-zero".into(),
            ));
        }

        Ok(Endpoint::from_shared(endpoint_url.to_string())
            .map_err(|e| ContractError::Transport(e.to_string()))?
            .tls_config(self.materials.client_tls_config(server_domain))
            .map_err(|e| ContractError::Transport(e.to_string()))?
            .connect_timeout(self.timeout)
            .timeout(self.timeout)
            .http2_keep_alive_interval(self.keep_alive_interval)
            .keep_alive_timeout(self.keep_alive_timeout)
            .keep_alive_while_idle(true))
    }

    /// Retorna um [`Channel`] em pool para `(endpoint_url, server_domain)` ou cria um novo canal mTLS.
    ///
    /// Valida `https://`, `server_domain` não vazio, timeout não nulo e configuração `ClientTlsConfig`
    /// antes de registrar o canal no pool. Deve ser chamado dentro de um runtime Tokio ativo.
    pub fn get_or_connect(
        &self,
        endpoint_url: &str,
        server_domain: &str,
    ) -> Result<Channel, ContractError> {
        let key = (endpoint_url.to_string(), server_domain.to_string());
        if !endpoint_url.starts_with("https://")
            || server_domain.trim().is_empty()
            || self.timeout.is_zero()
        {
            return self
                .build_endpoint(endpoint_url, server_domain)
                .map(|_| unreachable!());
        }

        {
            let guard = self.channels.read().map_err(|_| {
                ContractError::Transport("fail-closed: mTLS channel pool lock poisoned".into())
            })?;
            if let Some(channel) = guard.get(&key) {
                return Ok(channel.clone());
            }
        }

        let endpoint = self.build_endpoint(endpoint_url, server_domain)?;
        let mut guard = self.channels.write().map_err(|_| {
            ContractError::Transport("fail-closed: mTLS channel pool lock poisoned".into())
        })?;
        let channel = guard
            .entry(key)
            .or_insert_with(|| endpoint.connect_lazy())
            .clone();
        Ok(channel)
    }

    /// Remove um canal específico do pool, retornando `true` se existia.
    pub fn evict(&self, endpoint_url: &str, server_domain: &str) -> bool {
        let key = (endpoint_url.to_string(), server_domain.to_string());
        self.channels
            .write()
            .map(|mut guard| guard.remove(&key).is_some())
            .unwrap_or(false)
    }

    /// Retorna a quantidade de canais mTLS atualmente em pool.
    #[must_use]
    pub fn len(&self) -> usize {
        self.channels.read().map(|guard| guard.len()).unwrap_or(0)
    }

    /// Retorna `true` se o pool não contém nenhum canal registrado.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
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
            logical_clock: Some(LogicalClock {
                lamport: 1,
                vector: vec![VectorClockEntry {
                    node_id: "gateway".into(),
                    counter: 1,
                }],
            }),
            phi_c: Some(0.85),
            declared_effect: Some("prepare_release".into()),
        };
        let digest = sign_work_intent(&mut intent, &key);
        let verified = verify_work_intent(&intent, &key.verifying_key()).unwrap();
        assert_eq!(digest, verified);

        // Tampering with constitutional signals fails closed.
        let mut tampered_phi = intent.clone();
        tampered_phi.phi_c = Some(0.95);
        assert!(matches!(
            verify_work_intent(&tampered_phi, &key.verifying_key()),
            Err(ContractError::DigestMismatch { .. })
        ));
        let mut tampered_effect = intent.clone();
        tampered_effect.declared_effect = Some("bypass_constitution".into());
        assert!(matches!(
            verify_work_intent(&tampered_effect, &key.verifying_key()),
            Err(ContractError::DigestMismatch { .. })
        ));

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
            logical_clock: Some(LogicalClock {
                lamport: 1,
                vector: vec![],
            }),
            phi_c: None,
            declared_effect: None,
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
            logical_clock: Some(LogicalClock {
                lamport: 2,
                vector: vec![],
            }),
            goal_drift_e6: Some(10_000),
            preference_consistency_e6: Some(920_000),
            meta_train_loss_e6: Some(100_000),
            meta_eval_loss_e6: Some(140_000),
            causal_intervention_error_e6: Some(10_000),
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
            kernel_mode: REQUIRED_LEAN_KERNEL_MODE.into(),
            reason: "OK".into(),
            evaluated_at_unix: 102,
            canonical_digest: vec![],
            signer_public_key: vec![],
            signature: vec![],
            logical_clock: Some(LogicalClock {
                lamport: 3,
                vector: vec![],
            }),
            attestations: vec![],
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
            logical_clock: Some(LogicalClock {
                lamport: 4,
                vector: vec![],
            }),
            commit_certificate_digest: vec![0x88; 32],
            authority_token_digest: vec![0x99; 32],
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
            logical_clock: Some(LogicalClock {
                lamport: 1,
                vector: vec![],
            }),
            phi_c: None,
            declared_effect: None,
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
    fn golden_l10_quarantine_coherence_attestation_and_correlated_audit_roundtrip() {
        let k_hub = test_key(51);
        let k_other = test_key(52);

        let mut att = CrossValidationAttestation {
            protocol_version: PROTOCOL_VERSION.into(),
            hub_id: "hub-us-east".into(),
            region_id: "us-east-1".into(),
            subject_digest: vec![0xaa; 32],
            approved: true,
            verdict_code: AgiVerdictCode::Ok as i32,
            attested_at_unix: 1_735_000_100,
            canonical_digest: vec![],
            signer_public_key: vec![],
            signature: vec![],
            workload_identity: Some(WorkloadIdentityBinding {
                workload_id: "arkhe-verifier:hub-us-east".into(),
                binary_sha256: vec![0x11; 32],
                trusted_base_manifest_digest: vec![0x22; 32],
                compiler_version: "rustc-1.100.1".into(),
            }),
        };
        let d_att = sign_attestation(&mut att, &k_hub);
        assert_eq!(
            verify_attestation(&att, &k_hub.verifying_key()).unwrap(),
            d_att
        );
        assert!(matches!(
            verify_attestation(&att, &k_other.verifying_key()),
            Err(ContractError::UntrustedSigner { .. })
        ));
        let mut tampered_att = att.clone();
        tampered_att
            .workload_identity
            .as_mut()
            .unwrap()
            .trusted_base_manifest_digest = vec![0x33; 32];
        assert!(matches!(
            verify_attestation(&tampered_att, &k_hub.verifying_key()),
            Err(ContractError::DigestMismatch {
                kind: "CrossValidationAttestation"
            })
        ));

        let mut report = CoherenceReport {
            protocol_version: PROTOCOL_VERSION.into(),
            hub_id: "hub-us-east".into(),
            region_id: "us-east-1".into(),
            instance_id: "inst-1".into(),
            coherence_score_e6: 350_000,
            threshold_e6: 700_000,
            circuit_breaker_tripped: false,
            reported_at_unix: 1_735_000_101,
            reason: "coherence_drop".into(),
            canonical_digest: vec![],
            signer_public_key: vec![],
            signature: vec![],
            acal_attestation: None,
            ood_hold_state: OodHoldState::OodHold as i32,
        };
        let d_rep = sign_coherence_report(&mut report, &k_hub);
        assert_eq!(
            verify_coherence_report(&report, &k_hub.verifying_key()).unwrap(),
            d_rep
        );
        let mut tampered_report = report.clone();
        tampered_report.ood_hold_state = OodHoldState::Nominal as i32;
        assert!(matches!(
            verify_coherence_report(&tampered_report, &k_hub.verifying_key()),
            Err(ContractError::DigestMismatch {
                kind: "CoherenceReport"
            })
        ));

        let mut order = NetworkQuarantineOrder {
            protocol_version: PROTOCOL_VERSION.into(),
            order_id: "q-order-1".into(),
            issuer_hub_id: "hub-us-east".into(),
            region_id: "us-east-1".into(),
            reason: "coherence_below_threshold".into(),
            coherence_score_e6: 350_000,
            threshold_e6: 700_000,
            issued_at_unix: 1_735_000_102,
            expires_at_unix: 1_735_000_402,
            attestations: vec![att],
            canonical_digest: vec![],
            signer_public_key: vec![],
            signature: vec![],
            ood_hold_state: OodHoldState::Quarantined as i32,
        };
        let d_ord = sign_quarantine_order(&mut order, &k_hub);
        let (verified_ord, signer) = verify_quarantine_order_any_trusted(
            &order,
            &[k_other.verifying_key(), k_hub.verifying_key()],
        )
        .unwrap();
        assert_eq!(verified_ord, d_ord);
        assert_eq!(signer, k_hub.verifying_key());

        let mut ack = QuarantineAck {
            protocol_version: PROTOCOL_VERSION.into(),
            hub_id: "hub-us-east".into(),
            region_id: "us-east-1".into(),
            order_id: "q-order-1".into(),
            quarantine_active: true,
            acked_at_unix: 1_735_000_103,
            signer_public_key: vec![],
            signature: vec![],
            ood_hold_state: OodHoldState::Quarantined as i32,
        };
        let d_ack = sign_quarantine_ack(&mut ack, &k_hub);
        assert_eq!(
            verify_quarantine_ack(&ack, &k_hub.verifying_key()).unwrap(),
            d_ack
        );
        let mut tampered_ack = ack.clone();
        tampered_ack.ood_hold_state = OodHoldState::Nominal as i32;
        assert!(matches!(
            verify_quarantine_ack(&tampered_ack, &k_hub.verifying_key()),
            Err(ContractError::InvalidSignature {
                kind: "QuarantineAck"
            })
        ));

        let mut audit = CorrelatedAuditRecord {
            protocol_version: PROTOCOL_VERSION.into(),
            instance_id: "inst-1".into(),
            region_id: "us-east-1".into(),
            correlation_id: "corr-42".into(),
            logical_clock: 7,
            source_component: "arkhe-runtime".into(),
            stage: "complete".into(),
            intent_digest: vec![0xbb; 32],
            error_code: String::new(),
            payload_digest: vec![0xcc; 32],
            prev_hash: vec![0u8; 32],
            canonical_digest: vec![],
            signer_public_key: vec![],
            signature: vec![],
            acal_attestation: None,
        };
        let d_aud = sign_correlated_audit_record(&mut audit, &k_hub);
        assert_eq!(
            verify_correlated_audit_record(&audit, &k_hub.verifying_key()).unwrap(),
            d_aud
        );
    }

    #[test]
    fn hub_client_registry_contract_validates_defaults_and_generation() {
        let materials = MtlsMaterials {
            ca_cert_pem: b"ca".to_vec(),
            cert_pem: b"cert".to_vec(),
            key_pem: b"key".to_vec(),
        };
        let cfg = HubChannelConfig::default();
        assert!(!cfg.rpc_timeout.is_zero());
        assert!(cfg.keep_alive_while_idle);
        assert!(!cfg.http2_keep_alive_interval.is_zero());

        let registry = PersistentHubClientRegistry::new(materials, cfg);
        assert_eq!(registry.cached_channel_count(), 0);
        assert_eq!(registry.materials_generation(), 0);
        assert_eq!(registry.handshake_count(), 0);

        let ep = HubEndpointSpec::new("https://127.0.0.1:50051", "hub.arkhe.local");
        assert_eq!(ep.url, "https://127.0.0.1:50051");
        assert_eq!(ep.server_domain, "hub.arkhe.local");
    }

    #[test]
    fn mtls_channel_pool_enforces_fail_closed_validation_and_reuses_keys() {
        let cert_pem = concat!(
            "-----BEGIN CERTIFICATE-----\n",
            "MIIBizCCATGgAwIBAgIUE/QV51IKUBdfcoZw/zhmQpmb7E8wCgYIKoZIzj0EAwIw\n",
            "GzEZMBcGA1UEAwwQdGVzdC5hcmtoZS5sb2NhbDAeFw0yNjEyMTgxMTAyMTFaFw0z\n",
            "NjEyMTUxMTAyMTFaMBsxGTAXBgNVBAMMEHRlc3QuYXJraGUubG9jYWwwWTATBgcq\n",
            "hkjOPQIBBggqhkjOPQMBBwNCAARwKbuUBaO96+utn2lJfE9rxpavTKKpJ+nRM6/L\n",
            "+5PsqvcQIthQAgxHvl4pLb4Ru2tjztesvtGg7j1DRtneqHMio1MwUTAdBgNVHQ4E\n",
            "FgQUb8ZykMuYFA8qfwXDTxMO+A9AD6MwHwYDVR0jBBgwFoAUb8ZykMuYFA8qfwXD\n",
            "TxMO+A9AD6MwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNIADBFAiBvbzPx\n",
            "gkdlmg8vrAOBR1jfZhSadQCunOlbP/jrRXUghAIhAMKWfiHd7KtowbOqFwe6wl/C\n",
            "BNa8iBvhnuP8hjJK1gpZ\n",
            "-----END CERTIFICATE-----\n",
        )
        .as_bytes()
        .to_vec();
        let key_header = format!("-----BEGIN {}-----", "PRIVATE KEY");
        let key_footer = format!("-----END {}-----", "PRIVATE KEY");
        let key_pem = format!(
            "{key_header}\n\
             MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgk0FuI+r9eew05g4j\n\
             5BlStVpmOs6NShIvC4n2LeBoRK2hRANCAARwKbuUBaO96+utn2lJfE9rxpavTKKp\n\
             J+nRM6/L+5PsqvcQIthQAgxHvl4pLb4Ru2tjztesvtGg7j1DRtneqHMi\n\
             {key_footer}\n"
        )
        .into_bytes();
        let materials = MtlsMaterials {
            ca_cert_pem: cert_pem.clone(),
            cert_pem,
            key_pem,
        };

        // Timeout zero deve falhar em modo fail-closed.
        assert!(matches!(
            MtlsChannelPool::try_new(materials.clone(), Duration::ZERO),
            Err(ContractError::Transport(_))
        ));

        let pool = MtlsChannelPool::try_new(materials, Duration::from_secs(3))
            .expect("pool com timeout não nulo deve inicializar");
        assert!(pool.is_empty());

        // Keep-alive zero deve falhar em modo fail-closed.
        assert!(matches!(
            pool.clone()
                .with_http2_keep_alive(Duration::ZERO, Duration::from_secs(5)),
            Err(ContractError::Transport(_))
        ));
        assert!(matches!(
            pool.clone()
                .with_http2_keep_alive(Duration::from_secs(10), Duration::ZERO),
            Err(ContractError::Transport(_))
        ));

        // URLs sem https:// e server_domain vazio devem ser rejeitados sem poluir o pool.
        assert!(matches!(
            pool.get_or_connect("http://127.0.0.1:50051", "verifier.arkhe.local"),
            Err(ContractError::Transport(_))
        ));
        assert!(matches!(
            pool.get_or_connect("https://127.0.0.1:50051", "   "),
            Err(ContractError::Transport(_))
        ));
        assert!(pool.is_empty());

        // Materiais mTLS inválidos devem falhar em modo fail-closed sem poluir o pool.
        let bad_pool = MtlsChannelPool::try_new(
            MtlsMaterials {
                ca_cert_pem: b"not-a-pem".to_vec(),
                cert_pem: b"not-a-pem".to_vec(),
                key_pem: b"not-a-pem".to_vec(),
            },
            Duration::from_secs(3),
        )
        .unwrap();
        assert!(matches!(
            bad_pool.get_or_connect("https://127.0.0.1:50051", "verifier.arkhe.local"),
            Err(ContractError::Transport(_))
        ));
        assert!(bad_pool.is_empty());

        // Materiais mTLS válidos constroem Endpoint com ClientTlsConfig e keep-alive HTTP/2.
        let configured_pool = pool
            .with_http2_keep_alive(Duration::from_secs(15), Duration::from_secs(5))
            .expect("keep-alive não nulo deve ser aceito");
        let ep0 = configured_pool
            .build_endpoint("https://127.0.0.1:50051", "verifier-0.arkhe.local")
            .expect("endpoint https:// com PEM válido deve construir com sucesso");
        let ep1 = configured_pool
            .build_endpoint("https://127.0.0.1:50051", "verifier-1.arkhe.local")
            .expect("server_domain distinto deve construir endpoint válido");
        assert_eq!(ep0.uri().to_string(), "https://127.0.0.1:50051/");
        assert_eq!(ep1.uri().to_string(), "https://127.0.0.1:50051/");
        assert!(!configured_pool.evict("https://127.0.0.1:50051", "verifier-0.arkhe.local"));
        assert!(configured_pool.is_empty());
    }

    #[test]
    fn mtls_server_resilience_config_and_apply_enforce_canonical_defaults_and_fail_closed() {
        let cfg = MtlsServerResilienceConfig::default();
        assert_eq!(
            cfg.concurrency_limit_per_connection,
            DEFAULT_GRPC_CONCURRENCY_LIMIT_PER_CONNECTION
        );
        assert_eq!(cfg.concurrency_limit_per_connection, 64);
        assert_eq!(
            cfg.http2_keepalive_interval,
            DEFAULT_HTTP2_KEEP_ALIVE_INTERVAL
        );
        assert_eq!(cfg.http2_keepalive_interval, Duration::from_secs(30));
        assert_eq!(
            cfg.http2_keepalive_timeout,
            DEFAULT_HTTP2_KEEP_ALIVE_TIMEOUT
        );
        assert_eq!(cfg.http2_keepalive_timeout, Duration::from_secs(10));
        assert!(apply_server_resilience(tonic::transport::Server::builder(), &cfg).is_ok());

        let zero_concurrency = MtlsServerResilienceConfig {
            concurrency_limit_per_connection: 0,
            ..cfg
        };
        assert!(matches!(
            apply_server_resilience(tonic::transport::Server::builder(), &zero_concurrency),
            Err(ContractError::Transport(_))
        ));

        let zero_interval = MtlsServerResilienceConfig {
            http2_keepalive_interval: Duration::ZERO,
            ..cfg
        };
        assert!(matches!(
            apply_server_resilience(tonic::transport::Server::builder(), &zero_interval),
            Err(ContractError::Transport(_))
        ));

        let zero_timeout = MtlsServerResilienceConfig {
            http2_keepalive_timeout: Duration::ZERO,
            ..cfg
        };
        assert!(matches!(
            apply_server_resilience(tonic::transport::Server::builder(), &zero_timeout),
            Err(ContractError::Transport(_))
        ));
    }

    #[test]
    fn quarantine_fanout_retry_policy_retries_only_transient_codes_with_bounded_backoff() {
        let policy = QuarantineFanoutRetryPolicy::default();
        assert_eq!(policy.max_retries, 2);
        assert_eq!(policy.base_backoff, Duration::from_millis(20));
        assert!(policy.validate().is_ok());

        assert!(policy.is_retryable_status(&tonic::Status::unavailable("transient")));
        assert!(policy.is_retryable_status(&tonic::Status::deadline_exceeded("timeout")));
        assert!(!policy.is_retryable_status(&tonic::Status::permission_denied("bad sig")));
        assert!(!policy.is_retryable_status(&tonic::Status::invalid_argument("malformed")));
        assert!(!policy.is_retryable_status(&tonic::Status::unauthenticated("missing mtls")));
        assert!(!policy.is_retryable_status(&tonic::Status::internal("internal")));

        assert_eq!(policy.backoff_for_retry(0), Duration::from_millis(20));
        assert_eq!(policy.backoff_for_retry(1), Duration::from_millis(40));

        let invalid = QuarantineFanoutRetryPolicy {
            max_retries: 2,
            base_backoff: Duration::ZERO,
        };
        assert!(matches!(
            invalid.validate(),
            Err(ContractError::Transport(_))
        ));
    }
}
