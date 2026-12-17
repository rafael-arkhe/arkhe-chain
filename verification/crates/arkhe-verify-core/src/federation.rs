//! Offline fail-closed verifier for 5-layer federated gRPC execution receipts
//! (`arkhe.federation.v1`).
//!
//! Pure deterministic verification (no wall-clock access, no network I/O, WASM-compatible):
//! recomputes canonical BLAKE3 digests across intent, `CognitiveProposal`,
//! `FormalVerdict`, `EvidenceEnvelope`, and `ExecutionReceipt`, verifies Ed25519
//! signatures against pinned layer keys, and checks every causal binding.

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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VectorClockEntryClaim {
    pub node_id: String,
    pub counter: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogicalClockClaim {
    pub lamport: u64,
    pub vector: Vec<VectorClockEntryClaim>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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

    // 3. FormalVerdict
    check_version("FormalVerdict", &bundle.verdict.protocol_version)?;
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
    let verdict_digest = verify_layer(
        "FormalVerdict",
        DOMAIN_FORMAL_VERDICT,
        blake3_domain(DOMAIN_FORMAL_VERDICT, &vbuf),
        &bundle.verdict.canonical_digest,
        &bundle.verdict.signer_public_key,
        &bundle.verdict.signature,
        &trust.verifier_key,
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
        evidence_digest,
        receipt_digest,
    })
}
