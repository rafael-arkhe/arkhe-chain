use cosmwasm_schema::cw_serde;
use cosmwasm_std::Addr;
use cw_storage_plus::{Item, Map};

/// Esquema canônico inicial de duplo fator (Groth16 BN254 + TEE WAVS/SGX).
pub const PROOF_SCHEME_BN254_GROTH16_TEE_V1: &str = "PROOF_SCHEME_BN254_GROTH16_TEE_V1";

/// Orçamento alvo de gás para verificação BN254 na Juno mainnet v30/v31.
pub const DEFAULT_JUNO_BN254_GAS_BUDGET: u64 = 187_000;

/// Estado do ciclo de vida de um esquema criptográfico de prova.
#[cw_serde]
#[derive(Copy)]
pub enum ProofSchemeStatus {
    Active,
    Deprecated,
    Revoked,
}

#[cw_serde]
pub struct ProofSchemeRecord {
    pub status: ProofSchemeStatus,
    pub requires_dual_factor: bool,
}

/// Ponto G1 da curva BN254 em coordenadas afins big-endian (32 bytes cada, em hex).
#[cw_serde]
pub struct G1PointHex {
    pub x: String,
    pub y: String,
}

/// Ponto G2 da curva BN254 em convenção EIP-197: x = [x_im, x_re], y = [y_im, y_re].
#[cw_serde]
pub struct G2PointHex {
    pub x: [String; 2],
    pub y: [String; 2],
}

/// Chave de verificação Groth16 BN254 para 4 entradas públicas canônicas (5 pontos IC):
/// `[0]=digest, [1]=workload_id, [2]=publisher_id_hash, [3]=replicator_id_hash`.
#[cw_serde]
pub struct VerifyingKeyHex {
    pub alpha1: G1PointHex,
    pub beta2: G2PointHex,
    pub gamma2: G2PointHex,
    pub delta2: G2PointHex,
    pub ic: [G1PointHex; 5],
}

/// Política on-chain de verificação de atestação TEE WAVS/SGX.
#[cw_serde]
pub struct TeePolicy {
    pub quorum_threshold: u32,
    pub max_collateral_age_secs: u64,
    /// Chaves `mr_enclave || mr_signer` (64 bytes em hex) fixadas pela governança.
    pub pinned_measurements: Vec<String>,
    /// Chaves públicas secp256k1 (33 ou 65 bytes em hex) dos operadores WAVS/SGX autorizados.
    pub wavs_signers: Vec<String>,
    /// Status TCB permitidos (ex.: `["UpToDate"]`).
    pub allowed_tcb_statuses: Vec<String>,
}

#[cw_serde]
pub struct Config {
    pub governance: Addr,
    pub max_bn254_gas_budget: u64,
}

#[cw_serde]
pub struct VerifiedDigestRecord {
    pub scheme_id: String,
    pub workload_id: String,
    pub publisher_id_hash: String,
    pub replicator_id_hash: String,
}

pub const CONFIG: Item<Config> = Item::new("config");
pub const VERIFYING_KEY: Item<VerifyingKeyHex> = Item::new("verifying_key");
pub const TEE_POLICY: Item<TeePolicy> = Item::new("tee_policy");
pub const PROOF_SCHEMES: Map<&str, ProofSchemeRecord> = Map::new("proof_schemes");
pub const VERIFIED_DIGESTS: Map<&str, VerifiedDigestRecord> = Map::new("verified_digests");
