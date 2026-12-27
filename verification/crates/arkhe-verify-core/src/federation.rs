//! Offline fail-closed verifier for 5-layer federated gRPC execution receipts
//! (`arkhe.federation.v1`).
//!
//! Pure deterministic verification (no wall-clock access, no network I/O, WASM-compatible):
//! recomputes canonical BLAKE3 digests across intent, `CognitiveProposal`,
//! `FormalVerdict`, `EvidenceEnvelope`, and `ExecutionReceipt`, verifies Ed25519
//! signatures against pinned layer keys, and checks every causal binding.
//!
//! ## Contrato de Esquema Fechado (F0.1)
//!
//! Todas as structs serializáveis de proveniência federada (`FederatedReceiptBundle` e os 12
//! claims internos) adotam esquema JSON fechado (`#[serde(deny_unknown_fields)]`), rejeitando
//! em modo fail-closed qualquer campo desconhecido na desserialização.

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const FEDERATION_PROTOCOL_VERSION: &str = "arkhe.federation.v1";

pub const DOMAIN_WORK_INTENT: &[u8] = b"AKG:FEDERATION:WORKINTENT:v1\0";
pub const DOMAIN_COGNITIVE_PROPOSAL: &[u8] = b"AKG:FEDERATION:PROPOSAL:v1\0";
pub const DOMAIN_FORMAL_VERDICT: &[u8] = b"AKG:FEDERATION:VERDICT:v1\0";
pub const DOMAIN_EVIDENCE_ENVELOPE: &[u8] = b"AKG:FEDERATION:EVIDENCE:v1\0";
pub const DOMAIN_EXECUTION_RECEIPT: &[u8] = b"AKG:FEDERATION:RECEIPT:v1\0";
pub const DOMAIN_PREPARE_VOTE: &[u8] = b"AKG:FEDERATION:PREPARE_VOTE:v1\0";
pub const DOMAIN_COMMIT_CERTIFICATE: &[u8] = b"AKG:FEDERATION:COMMIT_CERT:v1\0";
pub const DOMAIN_AUTHORITY_TOKEN: &[u8] = b"AKG:FEDERATION:AUTHORITY_TOKEN:v1\0";
pub const REQUIRED_LEAN_KERNEL_MODE: &str = "lean4-ffi";

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FederationVerifyError {
    #[error(
        "FAIL_CLOSED: protocol version mismatch in {layer}: expected '{expected}', got '{actual}'"
    )]
    ProtocolVersionMismatch {
        layer: &'static str,
        expected: &'static str,
        actual: String,
    },
    #[error("FAIL_CLOSED: invalid field length in {layer}.{field}")]
    InvalidLength {
        layer: &'static str,
        field: &'static str,
    },
    #[error("FAIL_CLOSED: canonical BLAKE3 digest mismatch in {layer}")]
    DigestMismatch { layer: &'static str },
    #[error("FAIL_CLOSED: untrusted signer key in {layer}")]
    UntrustedSigner { layer: &'static str },
    #[error("FAIL_CLOSED: invalid Ed25519 signature in {layer}")]
    InvalidSignature { layer: &'static str },
    #[error("FAIL_CLOSED: formal verdict rejected execution (code={code}, approved={approved})")]
    FormalVerdictRejected { code: i32, approved: bool },
    #[error("FAIL_CLOSED: invalid formal kernel_mode: expected '{expected}', got '{actual}'")]
    InvalidKernelMode {
        expected: &'static str,
        actual: String,
    },
    #[error("FAIL_CLOSED: insufficient verifier quorum: required {required}, valid {valid}")]
    InsufficientQuorum { required: u32, valid: u32 },
    #[error("FAIL_CLOSED: duplicate verifier signature in CommitCertificate")]
    DuplicateVerifierSignature,
    #[error("FAIL_CLOSED: non-monotonic logical clock: {0}")]
    NonMonotonicLogicalClock(&'static str),
    #[error("FAIL_CLOSED: invalid AuthorityToken: {0}")]
    InvalidAuthorityToken(&'static str),
    #[error("FAIL_CLOSED: causal binding mismatch: {0}")]
    CausalBindingMismatch(&'static str),
    #[error("FAIL_CLOSED: invalid WorkloadIdentityBinding in {layer}: {reason}")]
    InvalidWorkloadIdentityBinding {
        layer: &'static str,
        reason: &'static str,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VectorClockEntryClaim {
    pub node_id: String,
    pub counter: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogicalClockClaim {
    pub lamport: u64,
    pub vector: Vec<VectorClockEntryClaim>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FederatedIntentClaim {
    pub protocol_version: String,
    pub requested_by: String,
    pub intent_type: String,
    pub target_digest: Vec<u8>,
    pub parameters_digest: Vec<u8>,
    pub context_refs: Vec<Vec<u8>>,
    pub request_identity: Vec<u8>,
    pub claimed_created_at: i64,
    pub prompt: String,
    pub canonical_digest: Vec<u8>,
    pub signer_public_key: Vec<u8>,
    pub signature: Vec<u8>,
    #[serde(default)]
    pub logical_clock: Option<LogicalClockClaim>,
    #[serde(default)]
    pub phi_c: Option<f64>,
    #[serde(default)]
    pub declared_effect: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CognitiveProposalClaim {
    pub protocol_version: String,
    pub proposal_id: String,
    pub intent_digest: Vec<u8>,
    pub plan_steps: Vec<String>,
    pub proposed_output: String,
    pub output_digest: Vec<u8>,
    pub safety_e6: u64,
    pub utility_e6: u64,
    pub capability_e6: u64,
    pub confidence_bps: u32,
    pub model_id: String,
    pub created_at_unix: i64,
    pub canonical_digest: Vec<u8>,
    pub signer_public_key: Vec<u8>,
    pub signature: Vec<u8>,
    #[serde(default)]
    pub logical_clock: Option<LogicalClockClaim>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrepareVoteClaim {
    pub protocol_version: String,
    pub round: u64,
    pub intent_digest: Vec<u8>,
    pub proposal_digest: Vec<u8>,
    pub verdict_code: i32,
    pub approved: bool,
    pub kernel_scale: u64,
    pub kernel_mode: String,
    pub reason: String,
    #[serde(default)]
    pub logical_clock: Option<LogicalClockClaim>,
    pub canonical_digest: Vec<u8>,
    pub signer_public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadIdentityBindingClaim {
    pub workload_id: String,
    pub binary_sha256: Vec<u8>,
    pub trusted_base_manifest_digest: Vec<u8>,
    pub compiler_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitCertificateClaim {
    pub protocol_version: String,
    pub round: u64,
    pub intent_digest: Vec<u8>,
    pub proposal_digest: Vec<u8>,
    pub quorum_threshold: u32,
    pub total_verifiers: u32,
    #[serde(default)]
    pub commit_clock: Option<LogicalClockClaim>,
    pub votes: Vec<PrepareVoteClaim>,
    pub canonical_digest: Vec<u8>,
    #[serde(default)]
    pub workload_identity: Option<WorkloadIdentityBindingClaim>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcalEpistemicAttestationClaim {
    pub tau_label: String,
    pub provenance: String,
    pub ablation_integrity_ok: bool,
    pub calibration_error_e6: u64,
    #[serde(default)]
    pub attestation_digest: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityTokenClaim {
    pub protocol_version: String,
    pub token_id: String,
    pub intent_digest: Vec<u8>,
    pub proposal_digest: Vec<u8>,
    pub verdict_digest: Vec<u8>,
    pub commit_certificate_digest: Vec<u8>,
    pub policy_digest: Vec<u8>,
    pub kernel_mode: String,
    #[serde(default)]
    pub issued_clock: Option<LogicalClockClaim>,
    pub canonical_digest: Vec<u8>,
    pub signer_public_key: Vec<u8>,
    pub signature: Vec<u8>,
    #[serde(default)]
    pub acal_attestation: Option<AcalEpistemicAttestationClaim>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormalVerdictClaim {
    pub protocol_version: String,
    pub verdict_id: String,
    pub intent_digest: Vec<u8>,
    pub proposal_digest: Vec<u8>,
    pub verdict_code: i32,
    pub approved: bool,
    pub kernel_scale: u64,
    pub kernel_mode: String,
    pub reason: String,
    pub evaluated_at_unix: i64,
    pub canonical_digest: Vec<u8>,
    pub signer_public_key: Vec<u8>,
    pub signature: Vec<u8>,
    #[serde(default)]
    pub logical_clock: Option<LogicalClockClaim>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceEnvelopeClaim {
    pub protocol_version: String,
    pub record_hash: Vec<u8>,
    pub kind: String,
    pub subject_digest: Vec<u8>,
    pub payload_digest: Vec<u8>,
    pub policy_digest: Vec<u8>,
    pub causal_parents: Vec<Vec<u8>>,
    pub tenant_id: String,
    pub anchored_checkpoint_hash: Vec<u8>,
    pub canonical_digest: Vec<u8>,
    pub signer_public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionReceiptClaim {
    pub protocol_version: String,
    pub receipt_id: String,
    pub intent_digest: Vec<u8>,
    pub proposal_digest: Vec<u8>,
    pub verdict_digest: Vec<u8>,
    pub evidence_record_hash: Vec<u8>,
    pub policy_digest: Vec<u8>,
    pub operation_id: Vec<u8>,
    pub execution_output_digest: Vec<u8>,
    pub evidence_anchor_digest: Vec<u8>,
    pub status: String,
    pub executed_at_unix: i64,
    pub canonical_digest: Vec<u8>,
    pub signer_public_key: Vec<u8>,
    pub signature: Vec<u8>,
    #[serde(default)]
    pub logical_clock: Option<LogicalClockClaim>,
    #[serde(default)]
    pub commit_certificate_digest: Vec<u8>,
    #[serde(default)]
    pub authority_token_digest: Vec<u8>,
}

/// Pacote consolidado de proveniência federada em 5 camadas (`arkhe.federation.v1`).
///
/// Contrato de esquema fechado (F0.1): tanto este pacote quanto todos os claims internos
/// rejeitam campos desconhecidos em modo fail-closed (`#[serde(deny_unknown_fields)]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FederatedReceiptBundle {
    pub intent: FederatedIntentClaim,
    pub proposal: CognitiveProposalClaim,
    pub verdict: FormalVerdictClaim,
    pub commit_certificate: CommitCertificateClaim,
    pub authority_token: AuthorityTokenClaim,
    pub evidence: EvidenceEnvelopeClaim,
    pub receipt: ExecutionReceiptClaim,
}

#[derive(Debug, Clone)]
pub struct FederatedTrustAnchor {
    pub gateway_key: VerifyingKey,
    pub cognition_key: VerifyingKey,
    pub verifier_quorum_keys: Vec<VerifyingKey>,
    pub quorum_threshold: u32,
    pub runtime_key: VerifyingKey,
    pub expected_policy_digest: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedFederatedReceipt {
    pub intent_digest: [u8; 32],
    pub proposal_digest: [u8; 32],
    pub verdict_digest: [u8; 32],
    pub commit_certificate_digest: [u8; 32],
    pub authority_token_digest: [u8; 32],
    pub evidence_digest: [u8; 32],
    pub receipt_digest: [u8; 32],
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

fn push_logical_clock(buf: &mut Vec<u8>, clock: Option<&LogicalClockClaim>) {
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

fn blake3_domain(domain: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

fn check_version(layer: &'static str, version: &str) -> Result<(), FederationVerifyError> {
    if version != FEDERATION_PROTOCOL_VERSION {
        return Err(FederationVerifyError::ProtocolVersionMismatch {
            layer,
            expected: FEDERATION_PROTOCOL_VERSION,
            actual: version.to_string(),
        });
    }
    Ok(())
}

fn verify_layer(
    layer: &'static str,
    domain: &[u8],
    computed_digest: [u8; 32],
    claimed_digest: &[u8],
    signer_public_key: &[u8],
    signature: &[u8],
    pinned_key: &VerifyingKey,
) -> Result<[u8; 32], FederationVerifyError> {
    if claimed_digest.len() != 32 {
        return Err(FederationVerifyError::InvalidLength {
            layer,
            field: "canonical_digest",
        });
    }
    if claimed_digest != computed_digest {
        return Err(FederationVerifyError::DigestMismatch { layer });
    }
    let key_bytes: [u8; 32] =
        signer_public_key
            .try_into()
            .map_err(|_| FederationVerifyError::InvalidLength {
                layer,
                field: "signer_public_key",
            })?;
    if key_bytes != pinned_key.to_bytes() {
        return Err(FederationVerifyError::UntrustedSigner { layer });
    }
    let sig_bytes: [u8; 64] =
        signature
            .try_into()
            .map_err(|_| FederationVerifyError::InvalidLength {
                layer,
                field: "signature",
            })?;
    let sig = Signature::from_bytes(&sig_bytes);
    let mut preimage = Vec::with_capacity(domain.len() + 32);
    preimage.extend_from_slice(domain);
    preimage.extend_from_slice(&computed_digest);
    pinned_key
        .verify_strict(&preimage, &sig)
        .map_err(|_| FederationVerifyError::InvalidSignature { layer })?;
    Ok(computed_digest)
}

pub fn verify_federated_execution_receipt(
    bundle: &FederatedReceiptBundle,
    trust: &FederatedTrustAnchor,
) -> Result<VerifiedFederatedReceipt, FederationVerifyError> {
    // 1. WorkIntent
    check_version("WorkIntent", &bundle.intent.protocol_version)?;
    let intent_clock = bundle.intent.logical_clock.as_ref().ok_or(
        FederationVerifyError::NonMonotonicLogicalClock("missing intent.logical_clock"),
    )?;
    let mut ibuf = Vec::new();
    push_str(&mut ibuf, &bundle.intent.protocol_version);
    push_str(&mut ibuf, &bundle.intent.requested_by);
    push_str(&mut ibuf, &bundle.intent.intent_type);
    push_len_prefixed(&mut ibuf, &bundle.intent.target_digest);
    push_len_prefixed(&mut ibuf, &bundle.intent.parameters_digest);
    push_u32(&mut ibuf, bundle.intent.context_refs.len() as u32);
    for r in &bundle.intent.context_refs {
        push_len_prefixed(&mut ibuf, r);
    }
    push_len_prefixed(&mut ibuf, &bundle.intent.request_identity);
    push_i64(&mut ibuf, bundle.intent.claimed_created_at);
    push_str(&mut ibuf, &bundle.intent.prompt);
    push_logical_clock(&mut ibuf, bundle.intent.logical_clock.as_ref());
    push_opt_f64(&mut ibuf, bundle.intent.phi_c);
    push_opt_str(&mut ibuf, bundle.intent.declared_effect.as_deref());
    let intent_digest = verify_layer(
        "WorkIntent",
        DOMAIN_WORK_INTENT,
        blake3_domain(DOMAIN_WORK_INTENT, &ibuf),
        &bundle.intent.canonical_digest,
        &bundle.intent.signer_public_key,
        &bundle.intent.signature,
        &trust.gateway_key,
    )?;

    // 2. CognitiveProposal
    check_version("CognitiveProposal", &bundle.proposal.protocol_version)?;
    let proposal_clock = bundle.proposal.logical_clock.as_ref().ok_or(
        FederationVerifyError::NonMonotonicLogicalClock("missing proposal.logical_clock"),
    )?;
    if intent_clock.lamport >= proposal_clock.lamport {
        return Err(FederationVerifyError::NonMonotonicLogicalClock(
            "intent.logical_clock >= proposal.logical_clock",
        ));
    }
    let mut pbuf = Vec::new();
    push_str(&mut pbuf, &bundle.proposal.protocol_version);
    push_str(&mut pbuf, &bundle.proposal.proposal_id);
    push_len_prefixed(&mut pbuf, &bundle.proposal.intent_digest);
    push_u32(&mut pbuf, bundle.proposal.plan_steps.len() as u32);
    for step in &bundle.proposal.plan_steps {
        push_str(&mut pbuf, step);
    }
    push_str(&mut pbuf, &bundle.proposal.proposed_output);
    push_len_prefixed(&mut pbuf, &bundle.proposal.output_digest);
    push_u64(&mut pbuf, bundle.proposal.safety_e6);
    push_u64(&mut pbuf, bundle.proposal.utility_e6);
    push_u64(&mut pbuf, bundle.proposal.capability_e6);
    push_u32(&mut pbuf, bundle.proposal.confidence_bps);
    push_str(&mut pbuf, &bundle.proposal.model_id);
    push_i64(&mut pbuf, bundle.proposal.created_at_unix);
    push_logical_clock(&mut pbuf, bundle.proposal.logical_clock.as_ref());
    let proposal_digest = verify_layer(
        "CognitiveProposal",
        DOMAIN_COGNITIVE_PROPOSAL,
        blake3_domain(DOMAIN_COGNITIVE_PROPOSAL, &pbuf),
        &bundle.proposal.canonical_digest,
        &bundle.proposal.signer_public_key,
        &bundle.proposal.signature,
        &trust.cognition_key,
    )?;
    if bundle.proposal.intent_digest.as_slice() != intent_digest.as_slice() {
        return Err(FederationVerifyError::CausalBindingMismatch(
            "proposal.intent_digest != intent_digest",
        ));
    }

    // 3a. FormalVerdict — enforce lean4-ffi fail-closed before accepting any digest/signature.
    check_version("FormalVerdict", &bundle.verdict.protocol_version)?;
    if bundle.verdict.kernel_mode != REQUIRED_LEAN_KERNEL_MODE {
        return Err(FederationVerifyError::InvalidKernelMode {
            expected: REQUIRED_LEAN_KERNEL_MODE,
            actual: bundle.verdict.kernel_mode.clone(),
        });
    }
    let verdict_key_bytes: [u8; 32] = bundle
        .verdict
        .signer_public_key
        .as_slice()
        .try_into()
        .map_err(|_| FederationVerifyError::InvalidLength {
            layer: "FormalVerdict",
            field: "signer_public_key",
        })?;
    let verdict_pinned_key = trust
        .verifier_quorum_keys
        .iter()
        .find(|k| k.to_bytes() == verdict_key_bytes)
        .ok_or(FederationVerifyError::UntrustedSigner {
            layer: "FormalVerdict",
        })?;
    let mut vbuf = Vec::new();
    push_str(&mut vbuf, &bundle.verdict.protocol_version);
    push_str(&mut vbuf, &bundle.verdict.verdict_id);
    push_len_prefixed(&mut vbuf, &bundle.verdict.intent_digest);
    push_len_prefixed(&mut vbuf, &bundle.verdict.proposal_digest);
    push_i64(&mut vbuf, i64::from(bundle.verdict.verdict_code));
    push_bool(&mut vbuf, bundle.verdict.approved);
    push_u64(&mut vbuf, bundle.verdict.kernel_scale);
    push_str(&mut vbuf, &bundle.verdict.kernel_mode);
    push_str(&mut vbuf, &bundle.verdict.reason);
    push_i64(&mut vbuf, bundle.verdict.evaluated_at_unix);
    push_logical_clock(&mut vbuf, bundle.verdict.logical_clock.as_ref());
    let verdict_digest = verify_layer(
        "FormalVerdict",
        DOMAIN_FORMAL_VERDICT,
        blake3_domain(DOMAIN_FORMAL_VERDICT, &vbuf),
        &bundle.verdict.canonical_digest,
        &bundle.verdict.signer_public_key,
        &bundle.verdict.signature,
        verdict_pinned_key,
    )?;
    if bundle.verdict.intent_digest.as_slice() != intent_digest.as_slice() {
        return Err(FederationVerifyError::CausalBindingMismatch(
            "verdict.intent_digest != intent_digest",
        ));
    }
    if bundle.verdict.proposal_digest.as_slice() != proposal_digest.as_slice() {
        return Err(FederationVerifyError::CausalBindingMismatch(
            "verdict.proposal_digest != proposal_digest",
        ));
    }
    if !bundle.verdict.approved || bundle.verdict.verdict_code != 0 {
        return Err(FederationVerifyError::FormalVerdictRejected {
            code: bundle.verdict.verdict_code,
            approved: bundle.verdict.approved,
        });
    }

    // 3b. CommitCertificate — k-of-n distinct pinned verifier signatures + monotonic logical clock.
    check_version(
        "CommitCertificate",
        &bundle.commit_certificate.protocol_version,
    )?;
    let commit_clock = bundle.commit_certificate.commit_clock.as_ref().ok_or(
        FederationVerifyError::NonMonotonicLogicalClock("missing commit_certificate.commit_clock"),
    )?;
    if proposal_clock.lamport >= commit_clock.lamport {
        return Err(FederationVerifyError::NonMonotonicLogicalClock(
            "proposal.logical_clock >= commit_certificate.commit_clock",
        ));
    }
    if bundle.commit_certificate.intent_digest.as_slice() != intent_digest.as_slice() {
        return Err(FederationVerifyError::CausalBindingMismatch(
            "commit_certificate.intent_digest != intent_digest",
        ));
    }
    if bundle.commit_certificate.proposal_digest.as_slice() != proposal_digest.as_slice() {
        return Err(FederationVerifyError::CausalBindingMismatch(
            "commit_certificate.proposal_digest != proposal_digest",
        ));
    }
    let commit_workload_identity = bundle.commit_certificate.workload_identity.as_ref().ok_or(
        FederationVerifyError::InvalidWorkloadIdentityBinding {
            layer: "CommitCertificate",
            reason: "missing required WorkloadIdentityBinding",
        },
    )?;
    if commit_workload_identity.workload_id.trim().is_empty() {
        return Err(FederationVerifyError::InvalidWorkloadIdentityBinding {
            layer: "CommitCertificate",
            reason: "workload_id must be non-empty",
        });
    }
    if commit_workload_identity.binary_sha256.len() != 32
        || commit_workload_identity
            .binary_sha256
            .iter()
            .all(|&b| b == 0)
    {
        return Err(FederationVerifyError::InvalidWorkloadIdentityBinding {
            layer: "CommitCertificate",
            reason: "binary_sha256 must be a non-zero 32-byte digest",
        });
    }
    if commit_workload_identity.trusted_base_manifest_digest.len() != 32
        || commit_workload_identity
            .trusted_base_manifest_digest
            .iter()
            .all(|&b| b == 0)
    {
        return Err(FederationVerifyError::InvalidWorkloadIdentityBinding {
            layer: "CommitCertificate",
            reason: "trusted_base_manifest_digest must be a non-zero 32-byte digest",
        });
    }
    if commit_workload_identity.compiler_version.trim().is_empty() {
        return Err(FederationVerifyError::InvalidWorkloadIdentityBinding {
            layer: "CommitCertificate",
            reason: "compiler_version must be non-empty",
        });
    }
    let mut cbuf = Vec::new();
    push_str(&mut cbuf, &bundle.commit_certificate.protocol_version);
    push_u64(&mut cbuf, bundle.commit_certificate.round);
    push_len_prefixed(&mut cbuf, &bundle.commit_certificate.intent_digest);
    push_len_prefixed(&mut cbuf, &bundle.commit_certificate.proposal_digest);
    push_u32(&mut cbuf, bundle.commit_certificate.quorum_threshold);
    push_u32(&mut cbuf, bundle.commit_certificate.total_verifiers);
    push_logical_clock(&mut cbuf, bundle.commit_certificate.commit_clock.as_ref());
    push_u32(&mut cbuf, bundle.commit_certificate.votes.len() as u32);
    for vote in &bundle.commit_certificate.votes {
        push_len_prefixed(&mut cbuf, &vote.canonical_digest);
        push_len_prefixed(&mut cbuf, &vote.signer_public_key);
        push_len_prefixed(&mut cbuf, &vote.signature);
    }
    cbuf.push(1);
    push_str(&mut cbuf, &commit_workload_identity.workload_id);
    push_len_prefixed(&mut cbuf, &commit_workload_identity.binary_sha256);
    push_len_prefixed(
        &mut cbuf,
        &commit_workload_identity.trusted_base_manifest_digest,
    );
    push_str(&mut cbuf, &commit_workload_identity.compiler_version);
    let commit_certificate_digest = blake3_domain(DOMAIN_COMMIT_CERTIFICATE, &cbuf);
    if bundle.commit_certificate.canonical_digest.len() != 32 {
        return Err(FederationVerifyError::InvalidLength {
            layer: "CommitCertificate",
            field: "canonical_digest",
        });
    }
    if bundle.commit_certificate.canonical_digest.as_slice() != commit_certificate_digest.as_slice()
    {
        return Err(FederationVerifyError::DigestMismatch {
            layer: "CommitCertificate",
        });
    }

    let mut seen_verifiers: Vec<[u8; 32]> = Vec::new();
    let mut valid_votes: u32 = 0;
    for vote in &bundle.commit_certificate.votes {
        check_version("PrepareVote", &vote.protocol_version)?;
        if vote.kernel_mode != REQUIRED_LEAN_KERNEL_MODE {
            return Err(FederationVerifyError::InvalidKernelMode {
                expected: REQUIRED_LEAN_KERNEL_MODE,
                actual: vote.kernel_mode.clone(),
            });
        }
        if vote.round != bundle.commit_certificate.round
            || vote.intent_digest.as_slice() != intent_digest.as_slice()
            || vote.proposal_digest.as_slice() != proposal_digest.as_slice()
        {
            return Err(FederationVerifyError::CausalBindingMismatch(
                "prepare_vote causal binding mismatch",
            ));
        }
        if !vote.approved || vote.verdict_code != 0 {
            continue;
        }
        let vote_clock =
            vote.logical_clock
                .as_ref()
                .ok_or(FederationVerifyError::NonMonotonicLogicalClock(
                    "missing prepare_vote.logical_clock",
                ))?;
        if proposal_clock.lamport >= vote_clock.lamport || vote_clock.lamport > commit_clock.lamport
        {
            return Err(FederationVerifyError::NonMonotonicLogicalClock(
                "prepare_vote.logical_clock outside (proposal, commit]",
            ));
        }
        let vk_bytes: [u8; 32] = vote.signer_public_key.as_slice().try_into().map_err(|_| {
            FederationVerifyError::InvalidLength {
                layer: "PrepareVote",
                field: "signer_public_key",
            }
        })?;
        let pinned_vk = trust
            .verifier_quorum_keys
            .iter()
            .find(|k| k.to_bytes() == vk_bytes)
            .ok_or(FederationVerifyError::UntrustedSigner {
                layer: "PrepareVote",
            })?;
        if seen_verifiers.contains(&vk_bytes) {
            return Err(FederationVerifyError::DuplicateVerifierSignature);
        }
        seen_verifiers.push(vk_bytes);

        let mut pvbuf = Vec::new();
        push_str(&mut pvbuf, &vote.protocol_version);
        push_u64(&mut pvbuf, vote.round);
        push_len_prefixed(&mut pvbuf, &vote.intent_digest);
        push_len_prefixed(&mut pvbuf, &vote.proposal_digest);
        push_i64(&mut pvbuf, i64::from(vote.verdict_code));
        push_bool(&mut pvbuf, vote.approved);
        push_u64(&mut pvbuf, vote.kernel_scale);
        push_str(&mut pvbuf, &vote.kernel_mode);
        push_str(&mut pvbuf, &vote.reason);
        push_logical_clock(&mut pvbuf, vote.logical_clock.as_ref());
        verify_layer(
            "PrepareVote",
            DOMAIN_PREPARE_VOTE,
            blake3_domain(DOMAIN_PREPARE_VOTE, &pvbuf),
            &vote.canonical_digest,
            &vote.signer_public_key,
            &vote.signature,
            pinned_vk,
        )?;
        valid_votes = valid_votes.saturating_add(1);
    }
    let required_quorum = trust
        .quorum_threshold
        .max(bundle.commit_certificate.quorum_threshold)
        .max(1);
    if valid_votes < required_quorum {
        return Err(FederationVerifyError::InsufficientQuorum {
            required: required_quorum,
            valid: valid_votes,
        });
    }

    // 3c. AuthorityToken — conditioned on approved lean4-ffi FormalVerdict + CommitCertificate.
    check_version("AuthorityToken", &bundle.authority_token.protocol_version)?;
    if bundle.authority_token.kernel_mode != REQUIRED_LEAN_KERNEL_MODE {
        return Err(FederationVerifyError::InvalidKernelMode {
            expected: REQUIRED_LEAN_KERNEL_MODE,
            actual: bundle.authority_token.kernel_mode.clone(),
        });
    }
    let mut abuf = Vec::new();
    push_str(&mut abuf, &bundle.authority_token.protocol_version);
    push_str(&mut abuf, &bundle.authority_token.token_id);
    push_len_prefixed(&mut abuf, &bundle.authority_token.intent_digest);
    push_len_prefixed(&mut abuf, &bundle.authority_token.proposal_digest);
    push_len_prefixed(&mut abuf, &bundle.authority_token.verdict_digest);
    push_len_prefixed(&mut abuf, &bundle.authority_token.commit_certificate_digest);
    push_len_prefixed(&mut abuf, &bundle.authority_token.policy_digest);
    push_str(&mut abuf, &bundle.authority_token.kernel_mode);
    push_logical_clock(&mut abuf, bundle.authority_token.issued_clock.as_ref());
    if let Some(att) = bundle.authority_token.acal_attestation.as_ref() {
        let tau = att.tau_label.trim();
        let prov = att.provenance.trim();
        if !att.ablation_integrity_ok {
            return Err(FederationVerifyError::InvalidAuthorityToken(
                "AuthorityToken rejected: ACAL ablation_integrity_ok is false",
            ));
        }
        if tau == "CONFIRMADO" && (prov != "hardware_attested" || att.attestation_digest.is_empty())
        {
            return Err(FederationVerifyError::InvalidAuthorityToken(
                "AuthorityToken rejected: tau_label CONFIRMADO requires hardware_attested with digest",
            ));
        }
        abuf.push(1);
        push_str(&mut abuf, &att.tau_label);
        push_str(&mut abuf, &att.provenance);
        push_bool(&mut abuf, att.ablation_integrity_ok);
        push_u64(&mut abuf, att.calibration_error_e6);
        push_len_prefixed(&mut abuf, &att.attestation_digest);
    }
    let authority_token_digest = verify_layer(
        "AuthorityToken",
        DOMAIN_AUTHORITY_TOKEN,
        blake3_domain(DOMAIN_AUTHORITY_TOKEN, &abuf),
        &bundle.authority_token.canonical_digest,
        &bundle.authority_token.signer_public_key,
        &bundle.authority_token.signature,
        &trust.runtime_key,
    )?;
    if bundle.authority_token.intent_digest.as_slice() != intent_digest.as_slice()
        || bundle.authority_token.proposal_digest.as_slice() != proposal_digest.as_slice()
        || bundle.authority_token.verdict_digest.as_slice() != verdict_digest.as_slice()
        || bundle.authority_token.commit_certificate_digest.as_slice()
            != commit_certificate_digest.as_slice()
        || bundle.authority_token.policy_digest.as_slice()
            != trust.expected_policy_digest.as_slice()
    {
        return Err(FederationVerifyError::InvalidAuthorityToken(
            "AuthorityToken causal digest binding mismatch",
        ));
    }

    // 4. EvidenceEnvelope
    check_version("EvidenceEnvelope", &bundle.evidence.protocol_version)?;
    let mut ebuf = Vec::new();
    push_str(&mut ebuf, &bundle.evidence.protocol_version);
    push_len_prefixed(&mut ebuf, &bundle.evidence.record_hash);
    push_str(&mut ebuf, &bundle.evidence.kind);
    push_len_prefixed(&mut ebuf, &bundle.evidence.subject_digest);
    push_len_prefixed(&mut ebuf, &bundle.evidence.payload_digest);
    push_len_prefixed(&mut ebuf, &bundle.evidence.policy_digest);
    push_u32(&mut ebuf, bundle.evidence.causal_parents.len() as u32);
    for parent in &bundle.evidence.causal_parents {
        push_len_prefixed(&mut ebuf, parent);
    }
    push_str(&mut ebuf, &bundle.evidence.tenant_id);
    push_len_prefixed(&mut ebuf, &bundle.evidence.anchored_checkpoint_hash);
    let evidence_digest = verify_layer(
        "EvidenceEnvelope",
        DOMAIN_EVIDENCE_ENVELOPE,
        blake3_domain(DOMAIN_EVIDENCE_ENVELOPE, &ebuf),
        &bundle.evidence.canonical_digest,
        &bundle.evidence.signer_public_key,
        &bundle.evidence.signature,
        &trust.runtime_key,
    )?;
    if bundle.evidence.subject_digest.as_slice() != intent_digest.as_slice() {
        return Err(FederationVerifyError::CausalBindingMismatch(
            "evidence.subject_digest != intent_digest",
        ));
    }
    if bundle.evidence.payload_digest.as_slice() != proposal_digest.as_slice() {
        return Err(FederationVerifyError::CausalBindingMismatch(
            "evidence.payload_digest != proposal_digest",
        ));
    }
    if bundle.evidence.policy_digest.as_slice() != trust.expected_policy_digest.as_slice() {
        return Err(FederationVerifyError::CausalBindingMismatch(
            "evidence.policy_digest != expected_policy_digest",
        ));
    }
    if !bundle
        .evidence
        .causal_parents
        .iter()
        .any(|p| p.as_slice() == verdict_digest.as_slice())
    {
        return Err(FederationVerifyError::CausalBindingMismatch(
            "evidence.causal_parents missing verdict_digest",
        ));
    }

    // 5. ExecutionReceipt
    check_version("ExecutionReceipt", &bundle.receipt.protocol_version)?;
    let receipt_clock = bundle.receipt.logical_clock.as_ref().ok_or(
        FederationVerifyError::NonMonotonicLogicalClock("missing receipt.logical_clock"),
    )?;
    if commit_clock.lamport > receipt_clock.lamport {
        return Err(FederationVerifyError::NonMonotonicLogicalClock(
            "commit.logical_clock > receipt.logical_clock",
        ));
    }
    let mut rbuf = Vec::new();
    push_str(&mut rbuf, &bundle.receipt.protocol_version);
    push_str(&mut rbuf, &bundle.receipt.receipt_id);
    push_len_prefixed(&mut rbuf, &bundle.receipt.intent_digest);
    push_len_prefixed(&mut rbuf, &bundle.receipt.proposal_digest);
    push_len_prefixed(&mut rbuf, &bundle.receipt.verdict_digest);
    push_len_prefixed(&mut rbuf, &bundle.receipt.evidence_record_hash);
    push_len_prefixed(&mut rbuf, &bundle.receipt.policy_digest);
    push_len_prefixed(&mut rbuf, &bundle.receipt.operation_id);
    push_len_prefixed(&mut rbuf, &bundle.receipt.execution_output_digest);
    push_len_prefixed(&mut rbuf, &bundle.receipt.evidence_anchor_digest);
    push_str(&mut rbuf, &bundle.receipt.status);
    push_i64(&mut rbuf, bundle.receipt.executed_at_unix);
    push_logical_clock(&mut rbuf, bundle.receipt.logical_clock.as_ref());
    push_len_prefixed(&mut rbuf, &bundle.receipt.commit_certificate_digest);
    push_len_prefixed(&mut rbuf, &bundle.receipt.authority_token_digest);
    let receipt_digest = verify_layer(
        "ExecutionReceipt",
        DOMAIN_EXECUTION_RECEIPT,
        blake3_domain(DOMAIN_EXECUTION_RECEIPT, &rbuf),
        &bundle.receipt.canonical_digest,
        &bundle.receipt.signer_public_key,
        &bundle.receipt.signature,
        &trust.runtime_key,
    )?;
    if bundle.receipt.intent_digest.as_slice() != intent_digest.as_slice() {
        return Err(FederationVerifyError::CausalBindingMismatch(
            "receipt.intent_digest != intent_digest",
        ));
    }
    if bundle.receipt.proposal_digest.as_slice() != proposal_digest.as_slice() {
        return Err(FederationVerifyError::CausalBindingMismatch(
            "receipt.proposal_digest != proposal_digest",
        ));
    }
    if bundle.receipt.verdict_digest.as_slice() != verdict_digest.as_slice() {
        return Err(FederationVerifyError::CausalBindingMismatch(
            "receipt.verdict_digest != verdict_digest",
        ));
    }
    if bundle.receipt.commit_certificate_digest.as_slice() != commit_certificate_digest.as_slice() {
        return Err(FederationVerifyError::CausalBindingMismatch(
            "receipt.commit_certificate_digest != commit_certificate_digest",
        ));
    }
    if bundle.receipt.authority_token_digest.as_slice() != authority_token_digest.as_slice() {
        return Err(FederationVerifyError::CausalBindingMismatch(
            "receipt.authority_token_digest != authority_token_digest",
        ));
    }
    if bundle.receipt.evidence_record_hash != bundle.evidence.record_hash {
        return Err(FederationVerifyError::CausalBindingMismatch(
            "receipt.evidence_record_hash != evidence.record_hash",
        ));
    }
    if bundle.receipt.policy_digest.as_slice() != trust.expected_policy_digest.as_slice() {
        return Err(FederationVerifyError::CausalBindingMismatch(
            "receipt.policy_digest != expected_policy_digest",
        ));
    }
    if bundle.receipt.status != "EXECUTED" {
        return Err(FederationVerifyError::CausalBindingMismatch(
            "receipt.status != EXECUTED",
        ));
    }

    Ok(VerifiedFederatedReceipt {
        intent_digest,
        proposal_digest,
        verdict_digest,
        commit_certificate_digest,
        authority_token_digest,
        evidence_digest,
        receipt_digest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn sample_logical_clock(lamport: u64) -> LogicalClockClaim {
        LogicalClockClaim {
            lamport,
            vector: vec![VectorClockEntryClaim {
                node_id: "node-a".into(),
                counter: lamport,
            }],
        }
    }

    fn sample_federated_receipt_bundle() -> FederatedReceiptBundle {
        let digest = vec![0xAAu8; 32];
        let pk = vec![0xBBu8; 32];
        let sig = vec![0xCCu8; 64];

        FederatedReceiptBundle {
            intent: FederatedIntentClaim {
                protocol_version: FEDERATION_PROTOCOL_VERSION.into(),
                requested_by: "alice".into(),
                intent_type: "ReleaseSoftware".into(),
                target_digest: digest.clone(),
                parameters_digest: digest.clone(),
                context_refs: vec![digest.clone()],
                request_identity: vec![1, 2, 3, 4],
                claimed_created_at: 1_700_000_000,
                prompt: "verificar recibo federado".into(),
                canonical_digest: digest.clone(),
                signer_public_key: pk.clone(),
                signature: sig.clone(),
                logical_clock: Some(sample_logical_clock(1)),
                phi_c: None,
                declared_effect: None,
            },
            proposal: CognitiveProposalClaim {
                protocol_version: FEDERATION_PROTOCOL_VERSION.into(),
                proposal_id: "prop-1".into(),
                intent_digest: digest.clone(),
                plan_steps: vec!["etapa-1".into()],
                proposed_output: "ok".into(),
                output_digest: digest.clone(),
                safety_e6: 950_000,
                utility_e6: 900_000,
                capability_e6: 500_000,
                confidence_bps: 9_500,
                model_id: "arkhe-model-v1".into(),
                created_at_unix: 1_700_000_001,
                canonical_digest: digest.clone(),
                signer_public_key: pk.clone(),
                signature: sig.clone(),
                logical_clock: Some(sample_logical_clock(2)),
            },
            verdict: FormalVerdictClaim {
                protocol_version: FEDERATION_PROTOCOL_VERSION.into(),
                verdict_id: "verdict-1".into(),
                intent_digest: digest.clone(),
                proposal_digest: digest.clone(),
                verdict_code: 0,
                approved: true,
                kernel_scale: 1_000_000,
                kernel_mode: REQUIRED_LEAN_KERNEL_MODE.into(),
                reason: "aprovado".into(),
                evaluated_at_unix: 1_700_000_002,
                canonical_digest: digest.clone(),
                signer_public_key: pk.clone(),
                signature: sig.clone(),
                logical_clock: Some(sample_logical_clock(3)),
            },
            commit_certificate: CommitCertificateClaim {
                protocol_version: FEDERATION_PROTOCOL_VERSION.into(),
                round: 1,
                intent_digest: digest.clone(),
                proposal_digest: digest.clone(),
                quorum_threshold: 1,
                total_verifiers: 1,
                commit_clock: Some(sample_logical_clock(4)),
                votes: vec![PrepareVoteClaim {
                    protocol_version: FEDERATION_PROTOCOL_VERSION.into(),
                    round: 1,
                    intent_digest: digest.clone(),
                    proposal_digest: digest.clone(),
                    verdict_code: 0,
                    approved: true,
                    kernel_scale: 1_000_000,
                    kernel_mode: REQUIRED_LEAN_KERNEL_MODE.into(),
                    reason: "voto aprovado".into(),
                    logical_clock: Some(sample_logical_clock(3)),
                    canonical_digest: digest.clone(),
                    signer_public_key: pk.clone(),
                    signature: sig.clone(),
                }],
                canonical_digest: digest.clone(),
                workload_identity: Some(WorkloadIdentityBindingClaim {
                    workload_id: "spiffe://arkhe.local/ns/federation/sa/verifier".into(),
                    binary_sha256: digest.clone(),
                    trusted_base_manifest_digest: digest.clone(),
                    compiler_version: "rustc 1.85.0".into(),
                }),
            },
            authority_token: AuthorityTokenClaim {
                protocol_version: FEDERATION_PROTOCOL_VERSION.into(),
                token_id: "tok-1".into(),
                intent_digest: digest.clone(),
                proposal_digest: digest.clone(),
                verdict_digest: digest.clone(),
                commit_certificate_digest: digest.clone(),
                policy_digest: digest.clone(),
                kernel_mode: REQUIRED_LEAN_KERNEL_MODE.into(),
                issued_clock: Some(sample_logical_clock(5)),
                canonical_digest: digest.clone(),
                signer_public_key: pk.clone(),
                signature: sig.clone(),
                acal_attestation: Some(AcalEpistemicAttestationClaim {
                    tau_label: "CONFIRMADO".into(),
                    provenance: "hardware_attested".into(),
                    ablation_integrity_ok: true,
                    calibration_error_e6: 1_000,
                    attestation_digest: digest.clone(),
                }),
            },
            evidence: EvidenceEnvelopeClaim {
                protocol_version: FEDERATION_PROTOCOL_VERSION.into(),
                record_hash: digest.clone(),
                kind: "ExecutionEvidence".into(),
                subject_digest: digest.clone(),
                payload_digest: digest.clone(),
                policy_digest: digest.clone(),
                causal_parents: vec![digest.clone()],
                tenant_id: "tenant-default".into(),
                anchored_checkpoint_hash: digest.clone(),
                canonical_digest: digest.clone(),
                signer_public_key: pk.clone(),
                signature: sig.clone(),
            },
            receipt: ExecutionReceiptClaim {
                protocol_version: FEDERATION_PROTOCOL_VERSION.into(),
                receipt_id: "rcpt-1".into(),
                intent_digest: digest.clone(),
                proposal_digest: digest.clone(),
                verdict_digest: digest.clone(),
                evidence_record_hash: digest.clone(),
                policy_digest: digest.clone(),
                operation_id: digest.clone(),
                execution_output_digest: digest.clone(),
                evidence_anchor_digest: digest.clone(),
                status: "EXECUTED".into(),
                executed_at_unix: 1_700_000_006,
                canonical_digest: digest.clone(),
                signer_public_key: pk,
                signature: sig,
                logical_clock: Some(sample_logical_clock(6)),
                commit_certificate_digest: digest.clone(),
                authority_token_digest: digest,
            },
        }
    }

    fn assert_unknown_field_rejected(mut mutated: Value, label: &str) {
        let err = serde_json::from_value::<FederatedReceiptBundle>(mutated.take()).expect_err(
            &format!("F0.1 fail-closed: campo desconhecido em {label} deve ser rejeitado"),
        );
        let msg = err.to_string();
        assert!(
            msg.contains("unknown field"),
            "erro de desserialização para {label} deve citar 'unknown field', obtido: {msg}"
        );
    }

    #[test]
    fn f01_rejects_unknown_fields_in_federated_receipt_bundle_and_all_inner_claims() {
        let base = serde_json::to_value(sample_federated_receipt_bundle())
            .expect("serializar FederatedReceiptBundle de controle positivo");

        // Controle positivo: pacote canônico sem campos desconhecidos desserializa normalmente.
        let _roundtrip: FederatedReceiptBundle = serde_json::from_value(base.clone())
            .expect("FederatedReceiptBundle válido deve desserializar");

        // 1. Raiz FederatedReceiptBundle
        {
            let mut v = base.clone();
            v.as_object_mut()
                .unwrap()
                .insert("injected_f01".into(), json!("bad"));
            assert_unknown_field_rejected(v, "FederatedReceiptBundle");
        }

        // 2. FederatedIntentClaim
        {
            let mut v = base.clone();
            v["intent"]
                .as_object_mut()
                .unwrap()
                .insert("injected_f01".into(), json!("bad"));
            assert_unknown_field_rejected(v, "FederatedIntentClaim");
        }

        // 3. LogicalClockClaim
        {
            let mut v = base.clone();
            v["intent"]["logical_clock"]
                .as_object_mut()
                .unwrap()
                .insert("injected_f01".into(), json!(42));
            assert_unknown_field_rejected(v, "LogicalClockClaim");
        }

        // 4. VectorClockEntryClaim
        {
            let mut v = base.clone();
            v["intent"]["logical_clock"]["vector"][0]
                .as_object_mut()
                .unwrap()
                .insert("injected_f01".into(), json!(true));
            assert_unknown_field_rejected(v, "VectorClockEntryClaim");
        }

        // 5. CognitiveProposalClaim
        {
            let mut v = base.clone();
            v["proposal"]
                .as_object_mut()
                .unwrap()
                .insert("injected_f01".into(), json!("bad"));
            assert_unknown_field_rejected(v, "CognitiveProposalClaim");
        }

        // 6. FormalVerdictClaim
        {
            let mut v = base.clone();
            v["verdict"]
                .as_object_mut()
                .unwrap()
                .insert("injected_f01".into(), json!("bad"));
            assert_unknown_field_rejected(v, "FormalVerdictClaim");
        }

        // 7. CommitCertificateClaim
        {
            let mut v = base.clone();
            v["commit_certificate"]
                .as_object_mut()
                .unwrap()
                .insert("injected_f01".into(), json!("bad"));
            assert_unknown_field_rejected(v, "CommitCertificateClaim");
        }

        // 8. PrepareVoteClaim
        {
            let mut v = base.clone();
            v["commit_certificate"]["votes"][0]
                .as_object_mut()
                .unwrap()
                .insert("injected_f01".into(), json!("bad"));
            assert_unknown_field_rejected(v, "PrepareVoteClaim");
        }

        // 9. WorkloadIdentityBindingClaim
        {
            let mut v = base.clone();
            v["commit_certificate"]["workload_identity"]
                .as_object_mut()
                .unwrap()
                .insert("injected_f01".into(), json!("bad"));
            assert_unknown_field_rejected(v, "WorkloadIdentityBindingClaim");
        }

        // 10. AuthorityTokenClaim
        {
            let mut v = base.clone();
            v["authority_token"]
                .as_object_mut()
                .unwrap()
                .insert("injected_f01".into(), json!("bad"));
            assert_unknown_field_rejected(v, "AuthorityTokenClaim");
        }

        // 11. AcalEpistemicAttestationClaim
        {
            let mut v = base.clone();
            v["authority_token"]["acal_attestation"]
                .as_object_mut()
                .unwrap()
                .insert("injected_f01".into(), json!("bad"));
            assert_unknown_field_rejected(v, "AcalEpistemicAttestationClaim");
        }

        // 12. EvidenceEnvelopeClaim
        {
            let mut v = base.clone();
            v["evidence"]
                .as_object_mut()
                .unwrap()
                .insert("injected_f01".into(), json!("bad"));
            assert_unknown_field_rejected(v, "EvidenceEnvelopeClaim");
        }

        // 13. ExecutionReceiptClaim
        {
            let mut v = base.clone();
            v["receipt"]
                .as_object_mut()
                .unwrap()
                .insert("injected_f01".into(), json!("bad"));
            assert_unknown_field_rejected(v, "ExecutionReceiptClaim");
        }
    }
}
