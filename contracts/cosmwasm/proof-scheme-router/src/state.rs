use cosmwasm_schema::cw_serde;
use cosmwasm_std::{Addr, Binary};
use cw_storage_plus::{Item, Map};

pub const SCHEME_BN254_GROTH16: &str = "PROOF_SCHEME_BN254_GROTH16";
pub const SCHEME_BLS12_381_GROTH16: &str = "PROOF_SCHEME_BLS12_381_GROTH16";
pub const SCHEME_PQ_STARK_HASH: &str = "PROOF_SCHEME_PQ_STARK_HASH";

/// Identificadores canônicos derivados por `keccak256` em paridade exata com `ReasonCodes.sol`.
pub const SCHEME_ID_BN254_GROTH16_HEX: &str =
    "0x15871e53162fb5e77cda3132b8566f1eab17eb02cbb028bfb25027e1c5b11c4c";
pub const SCHEME_ID_BLS12_381_GROTH16_HEX: &str =
    "0xd51bae8be05673a4f91326185fcc8a393171a8154078282d10f1bee27e417a74";
pub const SCHEME_ID_PQ_STARK_HASH_HEX: &str =
    "0xd8235ae526199a5aac16bf21d512e05a93df309fbf891f83adb281c64460efb7";

/// Normaliza tanto nomes simbólicos quanto digests `keccak256` (`0x...`) para a chave canônica.
pub fn canonical_scheme_id(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case(SCHEME_ID_BN254_GROTH16_HEX)
        || trimmed == SCHEME_BN254_GROTH16
    {
        return SCHEME_BN254_GROTH16.to_string();
    }
    if trimmed.eq_ignore_ascii_case(SCHEME_ID_BLS12_381_GROTH16_HEX)
        || trimmed == SCHEME_BLS12_381_GROTH16
    {
        return SCHEME_BLS12_381_GROTH16.to_string();
    }
    if trimmed.eq_ignore_ascii_case(SCHEME_ID_PQ_STARK_HASH_HEX)
        || trimmed == SCHEME_PQ_STARK_HASH
    {
        return SCHEME_PQ_STARK_HASH.to_string();
    }
    trimmed.to_string()
}

/// Retorna o identificador `keccak256` hex canônico para esquemas conhecidos.
pub fn scheme_id_to_keccak_hex(scheme_id: &str) -> Option<&'static str> {
    match canonical_scheme_id(scheme_id).as_str() {
        SCHEME_BN254_GROTH16 => Some(SCHEME_ID_BN254_GROTH16_HEX),
        SCHEME_BLS12_381_GROTH16 => Some(SCHEME_ID_BLS12_381_GROTH16_HEX),
        SCHEME_PQ_STARK_HASH => Some(SCHEME_ID_PQ_STARK_HASH_HEX),
        _ => None,
    }
}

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
