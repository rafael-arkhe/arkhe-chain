use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

/// Strict upper bound on a single CBOR guest witness frame (4 MiB), matching `arkhe-zkvm-guest`.
pub const MAX_GUEST_INPUT_BYTES: usize = 4 * 1024 * 1024;

/// Canonical RISC Zero BN254 Groth16 seal size: 4-byte verifier selector + 256-byte proof.
pub const GROTH16_SEAL_BYTES: usize = 4 + 256;

#[derive(Error, Debug)]
pub enum ProverError {
    #[error("Quadro de entrada do guest zkVM vazio ou excede o limite ({size} > {max} bytes)")]
    InputFrameOutOfBounds { size: usize, max: usize },
    #[error("Erro ao codificar entrada CBOR para o guest zkVM: {0}")]
    Encoding(String),
    #[error("Fila assíncrona do provador atingiu capacidade máxima")]
    QueueFull,
    #[error("Trabalho de prova não encontrado: {0}")]
    JobNotFound(String),
    #[error("Falha na execução ou compressão Groth16 do RISC Zero: {0}")]
    ProvingFailed(String),
    #[error("Falha na verificação do recibo RISC Zero (disable-dev-mode): {0}")]
    VerificationFailed(String),
    #[error("Erro no provedor remoto Bonsai: {0}")]
    Bonsai(String),
    #[error("Configuração inválida do provador: {0}")]
    Configuration(String),
}

// ============================================================================
// Guest Wire Types (CBOR-compatible with `p2p/crates/common/arkhe-zkvm-guest`)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettlementVoucher {
    pub chain_id: u64,
    pub verifying_contract: [u8; 20],
    pub channel_id: [u8; 32],
    pub cumulative_amount: u64,
    pub nonce: u64,
    pub settlement_digest: [u8; 32],
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettlementBatchInput {
    pub chain_id: u64,
    pub verifying_contract: [u8; 20],
    pub channel_id: [u8; 32],
    pub sender_pubkey: Vec<u8>,
    pub expected_sender_pubkey_hash: [u8; 32],
    pub max_deposit: u64,
    pub vouchers: Vec<SettlementVoucher>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettlementPublicValues {
    pub chain_id: u64,
    pub verifying_contract: [u8; 20],
    pub channel_id: [u8; 32],
    pub sender_pubkey_hash: [u8; 32],
    pub cumulative_amount: u64,
    pub nonce: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestValidatorSet {
    pub chain_id: String,
    pub epoch: u64,
    pub byzantine_nodes: usize,
    pub validators: BTreeMap<String, [u8; 32]>,
    pub validator_set_hash: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestBftVote {
    pub chain_id: String,
    pub epoch: u64,
    pub validator_set_hash: [u8; 32],
    pub voter_id: String,
    pub proposal_id: [u8; 32],
    pub approve: bool,
    pub round: u64,
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestQuorumCertificate {
    pub chain_id: String,
    pub epoch: u64,
    pub validator_set_hash: [u8; 32],
    pub proposal_id: [u8; 32],
    pub round: u64,
    pub approve: bool,
    pub votes: Vec<GuestBftVote>,
    pub certificate_hash: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BftQuorumInput {
    pub evm_chain_id: u64,
    pub governance_contract: [u8; 20],
    pub expected_validator_set_hash: [u8; 32],
    pub expected_epoch: u64,
    pub validator_set: GuestValidatorSet,
    pub certificate: GuestQuorumCertificate,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BftQuorumPublicValues {
    pub chain_id: u64,
    pub governance_contract: [u8; 20],
    pub validator_set_hash: [u8; 32],
    pub epoch: u64,
    pub proposal_id: [u8; 32],
    pub round: u64,
    pub approve: bool,
    pub signed_weight: u64,
    pub total_weight: u64,
    pub certificate_hash: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum GuestProvenanceRoute {
    AfirDefault = 0,
    TeeAccelerated = 1,
    ZkmlCertified = 2,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InferenceClaimInput {
    pub chain_id: u64,
    pub verifying_contract: [u8; 20],
    pub inference_root: [u8; 32],
    pub model_weights_cid_hash: [u8; 32],
    pub provenance_route: GuestProvenanceRoute,
    pub proof_digest: [u8; 32],
    pub measurement_digest: [u8; 32],
    pub prover_pubkey: Vec<u8>,
    pub signature_or_evidence: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InferencePublicValues {
    pub chain_id: u64,
    pub verifying_contract: [u8; 20],
    pub inference_root: [u8; 32],
    pub model_weights_cid_hash: [u8; 32],
    pub provenance_route: GuestProvenanceRoute,
    pub proof_digest: [u8; 32],
    pub measurement_digest: [u8; 32],
    pub prover_pubkey_hash: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GuestRequest {
    SettlementBatch(SettlementBatchInput),
    BftQuorum(BftQuorumInput),
    InferenceClaim(InferenceClaimInput),
}

/// Encodes a `GuestRequest` into a length-prefixed CBOR frame (`u32 LE len || cbor_bytes`)
/// matching the framing read by `p2p/crates/common/arkhe-zkvm-guest/src/main.rs`.
pub fn encode_guest_request_frame(request: &GuestRequest) -> Result<Vec<u8>, ProverError> {
    let mut cbor_bytes = Vec::new();
    ciborium::into_writer(request, &mut cbor_bytes)
        .map_err(|e| ProverError::Encoding(e.to_string()))?;
    if cbor_bytes.is_empty() || cbor_bytes.len() > MAX_GUEST_INPUT_BYTES {
        return Err(ProverError::InputFrameOutOfBounds {
            size: cbor_bytes.len(),
            max: MAX_GUEST_INPUT_BYTES,
        });
    }
    let len = u32::try_from(cbor_bytes.len()).map_err(|_| ProverError::InputFrameOutOfBounds {
        size: cbor_bytes.len(),
        max: MAX_GUEST_INPUT_BYTES,
    })?;
    let mut frame = Vec::with_capacity(4 + cbor_bytes.len());
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(&cbor_bytes);
    Ok(frame)
}

// ============================================================================
// Prover Service HTTP / Client Payloads
// ============================================================================

/// Verified BN254 Groth16 proof artifact ready for submission to `ArkheZkVerifier.sol`
/// via `PaymentChannel.sol`, `Governance.sol`, or `InferenceAttestation.sol`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofArtifact {
    /// Pinned RISC Zero guest `image_id` (passed as `programVKey` to `IZkVerifier.verifyProof`).
    pub program_vkey: [u8; 32],
    /// Solidity ABI-encoded public values committed to the RISC Zero journal.
    pub public_values: Vec<u8>,
    /// Canonical 260-byte RISC Zero BN254 Groth16 seal (`4-byte selector || 256-byte proof`).
    pub proof_bytes: Vec<u8>,
    /// SHA-256 digest of `public_values`.
    pub journal_digest: [u8; 32],
    /// RISC Zero `ReceiptClaim::ok(program_vkey, journal_digest)` digest.
    pub claim_digest: [u8; 32],
    /// 4-byte RISC Zero Groth16 verifier parameters selector.
    pub seal_selector: [u8; 4],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProverJobState {
    Queued,
    Proving,
    Completed,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitProofResponse {
    pub job_id: String,
    pub state: ProverJobState,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobStatusResponse {
    pub job_id: String,
    pub state: ProverJobState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact: Option<ProofArtifact>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}
