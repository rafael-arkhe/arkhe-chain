use cosmwasm_schema::cw_serde;
use cosmwasm_std::{Addr, Binary};
use cw_storage_plus::{Item, Map};

pub const SCHEME_BN254_GROTH16: &str = "PROOF_SCHEME_BN254_GROTH16";
pub const SCHEME_BLS12_381_GROTH16: &str = "PROOF_SCHEME_BLS12_381_GROTH16";
pub const SCHEME_PQ_STARK_HASH: &str = "PROOF_SCHEME_PQ_STARK_HASH";

/// Estado de ciclo de vida de um esquema de prova espelhado do hub EVM.
#[cw_serde]
pub enum ProofSchemeStatus {
    Active,
    Deprecated,
    Revoked,
}

/// Tipo de backend verificador despachado pelo adaptador CosmWasm.
#[cw_serde]
pub enum VerifierBackend {
    Bn254Groth16,
    Bls12381Groth16,
    PqHashStark,
}

/// Parâmetros AIR e FRI fixados por governança para verificação STARK via `winter-verifier`.
#[cw_serde]
pub struct StarkVerifierParams {
    /// Comprimento do trace de execução (potência de 2, >= 8).
    pub trace_length: u32,
    /// Fator de blowup LDE (potência de 2, >= 8).
    pub blowup_factor: u32,
    /// Número mínimo de consultas FRI.
    pub num_queries: u32,
    /// Fator de grinding (proof-of-work) em bits.
    pub grinding_factor: u32,
    /// Fator de dobramento FRI (4, 8 ou 16).
    pub fri_folding_factor: u32,
    /// Grau máximo do polinômio remanescente FRI.
    pub fri_remainder_max_degree: u32,
    /// Segurança conjecturada mínima exigida em bits (ex.: 96 ou 128).
    pub min_security_bits: u32,
}

/// Política de governança associada a um `proof_scheme_id` (espelhada do hub EVM).
#[cw_serde]
pub struct ProofSchemePolicy {
    pub scheme_id: String,
    pub backend: VerifierBackend,
    pub status: ProofSchemeStatus,
    pub sunset_timestamp: u64,
    pub requires_tee_co_attestation: bool,
    pub pinned_image_id_hex: String,
    /// Chave de verificação Groth16 comprimida (`ark_groth16::VerifyingKey`) fixada por governança.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verifying_key: Option<Binary>,
    /// Parâmetros AIR/FRI fixados por governança para provas PQ STARK.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stark_params: Option<StarkVerifierParams>,
}

/// Configuração global do adaptador espelho vinculado ao hub EVM.
#[cw_serde]
pub struct Config {
    pub governance: Addr,
    pub evm_hub_chain_id: u64,
    pub evm_hub_contract: String,
    pub hub_signer_pubkey: Binary,
    pub last_snapshot_nonce: u64,
    pub max_tee_age_secs: u64,
    pub pinned_tee_measurements_hex: Vec<String>,
    pub authorized_tee_pubkeys_hex: Vec<String>,
}

pub const CONFIG: Item<Config> = Item::new("config");
pub const SCHEME_POLICIES: Map<&str, ProofSchemePolicy> = Map::new("scheme_policies");
pub const MODEL_SCHEMES: Map<&str, String> = Map::new("model_schemes");
/// Registro controlado por governança mapeando `proof_scheme_id -> endereço do contrato verificador`.
pub const SCHEME_VERIFIERS: Map<&str, Addr> = Map::new("scheme_verifiers");
