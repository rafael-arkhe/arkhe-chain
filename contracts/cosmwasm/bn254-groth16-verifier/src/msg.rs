use cosmwasm_schema::{cw_serde, QueryResponses};
use cosmwasm_std::Binary;

use crate::bn254::Groth16ProofHex;
use crate::state::{ProofSchemeStatus, TeePolicy, VerifyingKeyHex};

/// Número canônico de sinais públicos exigidos em provas Groth16 BN254 de replicação independente:
/// `[0] = digest`, `[1] = workload_id`, `[2] = publisher_id_hash`, `[3] = replicator_id_hash`.
pub const PUBLIC_INPUTS_LEN: usize = 4;
/// Índice canônico do `digest` (mod `Fr`) em `public_inputs`.
pub const PUBLIC_INPUT_DIGEST_IDX: usize = 0;
/// Índice canônico do `workload_id` (mod `Fr`) em `public_inputs`.
pub const PUBLIC_INPUT_WORKLOAD_ID_IDX: usize = 1;
/// Índice canônico do `publisher_id_hash` (mod `Fr`) em `public_inputs`.
pub const PUBLIC_INPUT_PUBLISHER_ID_HASH_IDX: usize = 2;
/// Índice canônico do `replicator_id_hash` (mod `Fr`) em `public_inputs`.
pub const PUBLIC_INPUT_REPLICATOR_ID_HASH_IDX: usize = 3;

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
    /// ao mesmo `digest` e ao mesmo `workload_id`, exigindo `publisher_id_hash` e
    /// `replicator_id_hash` não-nulos e estritamente distintos em `public_inputs[2..4]`.
    VerifyDualFactor {
        scheme_id: String,
        digest: String,
        /// Identificador canônico de 32 bytes (hex) do workload vinculado simultaneamente
        /// a `public_inputs[1]` (mod Fr) da prova BN254 e ao envelope TEE WAVS/SGX.
        workload_id: String,
        proof: Groth16ProofHex,
        /// Layout canônico obrigatório de 4 sinais públicos (mod Fr):
        /// `[0]=digest, [1]=workload_id, [2]=publisher_id_hash, [3]=replicator_id_hash`.
        public_inputs: [String; PUBLIC_INPUTS_LEN],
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
        /// Layout canônico obrigatório de 4 sinais públicos (mod Fr):
        /// `[0]=digest, [1]=workload_id, [2]=publisher_id_hash, [3]=replicator_id_hash`.
        public_inputs: [String; PUBLIC_INPUTS_LEN],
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
    pub publisher_id_hash: Option<String>,
    pub replicator_id_hash: Option<String>,
}
