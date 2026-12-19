use cosmwasm_schema::{cw_serde, QueryResponses};
use cosmwasm_std::Binary;

use crate::bn254::Groth16ProofHex;
use crate::state::{ProofSchemeStatus, TeePolicy, VerifyingKeyHex};

#[cw_serde]
pub struct InstantiateMsg {
    pub governance: Option<String>,
    pub max_bn254_gas_budget: Option<u64>,
    pub tee_policy: TeePolicy,
}

/// Atestação TEE WAVS/SGX com `report_data` de 64 bytes compatível com `arkhe-tee`.
#[cw_serde]
pub struct TeeAttestationMsg {
    /// Digest de 32 bytes (hex) da ação ou liquidação de bloco.
    pub digest: String,
    /// Identificador canônico de 32 bytes (hex) do workload atestado pelo enclave TEE.
    pub workload_id: String,
    /// `report_data` de 64 bytes (`BLAKE3("ARKHE-TEE" || digest || workload_id) || 0x00*32`).
    pub report_data: Binary,
    /// Medição `mr_enclave || mr_signer` (64 bytes em hex).
    pub enclave_measurement: String,
    /// Timestamp Unix (segundos) de coleta do colateral DCAP.
    pub collateral_fetched_at: u64,
    /// Status TCB reportado (ex.: `"UpToDate"`).
    pub tcb_status: String,
    /// Assinaturas secp256k1 compactas (64 bytes) acompanhadas da chave pública do operador WAVS/SGX.
    pub signatures: Vec<WavsSignatureMsg>,
}

#[cw_serde]
pub struct WavsSignatureMsg {
    pub signer_pubkey_hex: String,
    pub signature: Binary,
}

#[cw_serde]
pub enum ExecuteMsg {
    SetVerifyingKey {
        vk: VerifyingKeyHex,
    },
    UpdateTeePolicy {
        tee_policy: TeePolicy,
    },
    RegisterProofScheme {
        scheme_id: String,
        requires_dual_factor: bool,
    },
    DeprecateProofScheme {
        scheme_id: String,
    },
    RevokeProofScheme {
        scheme_id: String,
    },
    /// Verifica simultaneamente prova Groth16 BN254 e atestação TEE WAVS/SGX vinculadas
    /// ao mesmo `digest` e ao mesmo `workload_id`.
    VerifyDualFactor {
        scheme_id: String,
        digest: String,
        /// Identificador canônico de 32 bytes (hex) do workload vinculado simultaneamente
        /// a `public_inputs[1]` (mod Fr) da prova BN254 e ao envelope TEE WAVS/SGX.
        workload_id: String,
        proof: Groth16ProofHex,
        public_inputs: [String; 2],
        tee_attestation: Option<TeeAttestationMsg>,
    },
}

#[cw_serde]
#[derive(QueryResponses)]
pub enum QueryMsg {
    #[returns(ConfigResponse)]
    Config {},
    #[returns(ProofSchemeResponse)]
    ProofScheme { scheme_id: String },
    #[returns(VerifyGroth16Response)]
    VerifyGroth16 {
        proof: Box<Groth16ProofHex>,
        public_inputs: [String; 2],
    },
    /// Interface padrão plugável de verificação de envelope de prova consumida pelo `proof-scheme-router`.
    #[returns(VerifyProofEnvelopeResponse)]
    VerifyProofEnvelope {
        proof_scheme_id: String,
        proof_envelope: Binary,
        public_inputs_hex: Vec<String>,
    },
    #[returns(VerifiedDigestResponse)]
    VerifiedDigest { digest: String },
}

#[cw_serde]
pub struct VerifyProofEnvelopeResponse {
    pub valid: bool,
    pub reason_code: String,
}

#[cw_serde]
pub struct ConfigResponse {
    pub governance: String,
    pub max_bn254_gas_budget: u64,
    pub vk_configured: bool,
}

#[cw_serde]
pub struct ProofSchemeResponse {
    pub scheme_id: String,
    pub status: Option<ProofSchemeStatus>,
    pub requires_dual_factor: bool,
}

#[cw_serde]
pub struct VerifyGroth16Response {
    pub valid: bool,
    pub estimated_juno_gas: u64,
    pub within_gas_budget: bool,
}

#[cw_serde]
pub struct VerifiedDigestResponse {
    pub verified: bool,
    pub scheme_id: Option<String>,
    pub workload_id: Option<String>,
}
