use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::Sp1ProverError;

/// Tamanho exato da prova BN254 Groth16 sem prefixo esperada por `ArkheZkVerifier.sol:L163`.
pub const GROTH16_PROOF_LEN: usize = 256;

/// Tamanho do prefixo seletor de 4 bytes emitido pelo SP1 (`VERIFIER_HASH[:4]`).
pub const SP1_VERIFIER_SELECTOR_LEN: usize = 4;

/// Tamanho total retornado por `SP1ProofWithPublicValues::bytes()` para Groth16 (4 + 256).
pub const SP1_PREFIXED_GROTH16_PROOF_LEN: usize = SP1_VERIFIER_SELECTOR_LEN + GROTH16_PROOF_LEN;

/// Separador de domínio canônico de liquidação alinhado com `arkhe-zkvm-guest` e `arkhe-hyperspace-sdk`.
pub const SETTLEMENT_DOMAIN: &[u8] = b"arkhe.hyperspace.payment_settlement.v2";

/// Separador de domínio canônico para `report_data` Intel TDX alinhado com `arkhe-zkvm-guest`.
pub const TDX_REPORT_DATA_DOMAIN: &[u8] = b"ARKHE:TDX:INFERENCE_CLAIM:v1";

/// Separador de domínio canônico para entradas públicas ZKML alinhado com `arkhe-zkvm-guest`.
pub const ZKML_PUBLIC_INPUTS_DOMAIN: &[u8] = b"ARKHE:ZKML:INFERENCE_CLAIM:v1";

/// Voucher ML-DSA-65 compatível com o formato CBOR de `arkhe-zkvm-guest::SettlementVoucher`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettlementVoucher {
    pub chain_id: u64,
    pub verifying_contract: [u8; 20],
    pub channel_id: [u8; 32],
    pub cumulative_amount: u64,
    pub nonce: u64,
    pub settlement_digest: [u8; 32],
    pub signature: Vec<u8>,
}

/// Entrada de lote de liquidação compatível com `arkhe-zkvm-guest::SettlementBatchInput`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettlementBatchInput {
    pub chain_id: u64,
    pub verifying_contract: [u8; 20],
    pub channel_id: [u8; 32],
    pub sender_pubkey: Vec<u8>,
    pub expected_sender_pubkey_hash: [u8; 32],
    pub max_deposit: u64,
    pub vouchers: Vec<SettlementVoucher>,
}

/// Conjunto de validadores compatível com `arkhe-zkvm-guest::GuestValidatorSet`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestValidatorSet {
    pub chain_id: String,
    pub epoch: u64,
    pub byzantine_nodes: usize,
    pub validators: BTreeMap<String, [u8; 32]>,
    pub validator_set_hash: [u8; 32],
}

/// Voto BFT Ed25519 compatível com `arkhe-zkvm-guest::GuestBftVote`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

/// Certificado de quórum BFT compatível com `arkhe-zkvm-guest::GuestQuorumCertificate`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

/// Entrada de verificação de quórum BFT compatível com `arkhe-zkvm-guest::BftQuorumInput`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BftQuorumInput {
    pub evm_chain_id: u64,
    pub governance_contract: [u8; 20],
    pub expected_validator_set_hash: [u8; 32],
    pub expected_epoch: u64,
    pub validator_set: GuestValidatorSet,
    pub certificate: GuestQuorumCertificate,
}

/// Rota de proveniência compatível com `arkhe-zkvm-guest::GuestProvenanceRoute`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[repr(u8)]
pub enum GuestProvenanceRoute {
    AfirDefault = 0,
    TeeAccelerated = 1,
    ZkmlCertified = 2,
}

/// Colateral Intel TDX DCAP estruturado compatível com `arkhe-zkvm-guest::TdxQuoteCollateralInput`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TdxQuoteCollateralInput {
    pub pck_certificate_chain: Vec<u8>,
    pub tcb_info: Vec<u8>,
    pub tcb_info_signature: Vec<u8>,
    pub qe_identity: Vec<u8>,
    pub qe_identity_signature: Vec<u8>,
    pub root_ca_crl: Vec<u8>,
    pub pck_crl: Vec<u8>,
    pub pinned_intel_root_ca_digest: [u8; 32],
    pub collateral_not_after_unix_secs: u64,
    pub reference_time_unix_secs: u64,
}

/// Entrada estruturada de verificação ZKML compatível com `arkhe-zkvm-guest::ZkmlVerificationInput`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZkmlVerificationInput {
    pub proof_system: String,
    pub verifying_key_digest: [u8; 32],
    pub verifying_key_bytes: Vec<u8>,
    pub public_inputs_commitment: [u8; 32],
}

/// Entrada de reivindicação de inferência compatível com `arkhe-zkvm-guest::InferenceClaimInput`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    #[serde(default)]
    pub tdx_collateral: Option<TdxQuoteCollateralInput>,
    #[serde(default)]
    pub zkml_input: Option<ZkmlVerificationInput>,
}

/// Deriva o `report_data` canônico de 64 bytes esperado por `arkhe-zkvm-guest::tdx_report_data_commitment`.
pub fn tdx_report_data_commitment(
    chain_id: u64,
    verifying_contract: &[u8; 20],
    inference_root: &[u8; 32],
    model_weights_cid_hash: &[u8; 32],
) -> [u8; 64] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(TDX_REPORT_DATA_DOMAIN);
    hasher.update(&chain_id.to_be_bytes());
    hasher.update(verifying_contract);
    hasher.update(inference_root);
    hasher.update(model_weights_cid_hash);
    let mut out = [0u8; 64];
    hasher.finalize_xof().fill(&mut out);
    out
}

/// Deriva o compromisso canônico de 32 bytes das entradas públicas ZKML esperado por
/// `arkhe-zkvm-guest::zkml_public_inputs_commitment`.
pub fn zkml_public_inputs_commitment(
    chain_id: u64,
    verifying_contract: &[u8; 20],
    inference_root: &[u8; 32],
    model_weights_cid_hash: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(ZKML_PUBLIC_INPUTS_DOMAIN);
    hasher.update(&chain_id.to_be_bytes());
    hasher.update(verifying_contract);
    hasher.update(inference_root);
    hasher.update(model_weights_cid_hash);
    *hasher.finalize().as_bytes()
}

/// Requisição unificada enviada via `SP1Stdin::write_vec` ao guest `arkhe-zkvm-guest`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum GuestRequest {
    SettlementBatch(SettlementBatchInput),
    BftQuorum(BftQuorumInput),
    InferenceClaim(InferenceClaimInput),
}

impl GuestRequest {
    /// Identificador curto da variante para telemetria e logs estruturados.
    pub fn kind(&self) -> &'static str {
        match self {
            GuestRequest::SettlementBatch(_) => "settlement_batch",
            GuestRequest::BftQuorum(_) => "bft_quorum",
            GuestRequest::InferenceClaim(_) => "inference_claim",
        }
    }
}

/// Artefato de prova BN254 Groth16 pronto para submissão em `ArkheZkVerifier.verifyProof`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sp1Groth16Proof {
    /// Escalar BN254 `programVKey` (32 bytes big-endian, `< SNARK_SCALAR_FIELD`).
    pub program_vkey: [u8; 32],
    /// Valores públicos ABI-encoded emitidos pelo guest via `sp1_zkvm::io::commit_slice`.
    pub public_values: Vec<u8>,
    /// Prova BN254 Groth16 de 256 bytes (`A.x, A.y, B.x1, B.x2, B.y1, B.y2, C.x, C.y`)
    /// já sem o prefixo seletor de 4 bytes do SP1.
    pub proof_bytes: Vec<u8>,
    /// Prefixo seletor de 4 bytes do SP1 (`VERIFIER_HASH[:4]`), quando presente na saída bruta do SDK.
    pub sp1_verifier_selector: Option<[u8; 4]>,
}

/// Serializa uma [`GuestRequest`] em CBOR para envio ao guest `arkhe-zkvm-guest`.
pub fn encode_guest_request_cbor(request: &GuestRequest) -> Result<Vec<u8>, Sp1ProverError> {
    let mut bytes = Vec::new();
    ciborium::into_writer(request, &mut bytes)
        .map_err(|err| Sp1ProverError::Serialization(err.to_string()))?;
    Ok(bytes)
}

/// Remove o prefixo seletor de 4 bytes do SP1 (quando presente) para produzir a prova
/// BN254 Groth16 de exatamente 256 bytes exigida por `ArkheZkVerifier.sol:L163`.
pub fn strip_sp1_proof_prefix(
    raw_proof: &[u8],
) -> Result<([u8; GROTH16_PROOF_LEN], Option<[u8; 4]>), Sp1ProverError> {
    let (selector, body) = match raw_proof.len() {
        SP1_PREFIXED_GROTH16_PROOF_LEN => {
            let mut sel = [0u8; SP1_VERIFIER_SELECTOR_LEN];
            sel.copy_from_slice(&raw_proof[..SP1_VERIFIER_SELECTOR_LEN]);
            (Some(sel), &raw_proof[SP1_VERIFIER_SELECTOR_LEN..])
        }
        GROTH16_PROOF_LEN => (None, raw_proof),
        other => {
            return Err(Sp1ProverError::InvalidProofLength {
                actual: other,
                expected_raw: GROTH16_PROOF_LEN,
                expected_prefixed: SP1_PREFIXED_GROTH16_PROOF_LEN,
            });
        }
    };

    // Rejeita pontos identidade (A == (0,0) ou C == (0,0)), espelhando ArkheZkVerifier.sol:L183.
    let a_is_zero = body[0..64].iter().all(|&b| b == 0);
    let c_is_zero = body[192..256].iter().all(|&b| b == 0);
    if a_is_zero || c_is_zero {
        return Err(Sp1ProverError::ZeroProofPoint);
    }

    let mut proof = [0u8; GROTH16_PROOF_LEN];
    proof.copy_from_slice(body);
    Ok((proof, selector))
}

/// Decodifica uma string hexadecimal de `programVKey` (com ou sem prefixo `0x`) para 32 bytes.
pub fn parse_vkey_hex(vkey_hex: &str) -> Result<[u8; 32], Sp1ProverError> {
    let trimmed = vkey_hex
        .trim()
        .strip_prefix("0x")
        .or_else(|| vkey_hex.trim().strip_prefix("0X"))
        .unwrap_or_else(|| vkey_hex.trim());
    let decoded =
        hex::decode(trimmed).map_err(|err| Sp1ProverError::InvalidProgramVKey(err.to_string()))?;
    if decoded.len() != 32 {
        return Err(Sp1ProverError::InvalidProgramVKey(format!(
            "comprimento inválido: esperado 32 bytes, obtido {}",
            decoded.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    if out == [0u8; 32] {
        return Err(Sp1ProverError::InvalidProgramVKey(
            "programVKey não pode ser zero".into(),
        ));
    }
    Ok(out)
}
