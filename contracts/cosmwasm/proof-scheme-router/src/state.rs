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

/// Chave de verificação Groth16 (pontos comprimidos canônicos `ark-serialize`) configurada por governança.
#[cw_serde]
pub struct Groth16VerifyingKey {
    /// Ponto G1 `alpha` comprimido (32 bytes em BN254; 48 bytes em BLS12-381).
    pub alpha_g1: Binary,
    /// Ponto G2 `beta` comprimido (64 bytes em BN254; 96 bytes em BLS12-381).
    pub beta_g2: Binary,
    /// Ponto G2 `gamma` comprimido (64 bytes em BN254; 96 bytes em BLS12-381).
    pub gamma_g2: Binary,
    /// Ponto G2 `delta` comprimido (64 bytes em BN254; 96 bytes em BLS12-381).
    pub delta_g2: Binary,
    /// Vetor `IC` de pontos G1 comprimidos (`IC.len() == public_inputs.len() + 1`).
    pub ic: Vec<Binary>,
}

/// Parâmetros mínimos de segurança FRI/STARK fixados por governança para `PqHashStark`.
#[cw_serde]
pub struct StarkParams {
    /// Número mínimo de rodadas de dobra FRI (`log2(trace_len)`).
    pub min_fri_layers: u8,
    /// Número mínimo de consultas FRI de abertura Merkle.
    pub min_fri_queries: u8,
    /// Fator mínimo de expansão LDE em potência de 2 (`log2(blowup_factor)`).
    pub min_log_blowup: u8,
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
    /// Chave de verificação Groth16 fixada por governança (obrigatória para BN254 e BLS12-381).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verifying_key: Option<Groth16VerifyingKey>,
    /// Parâmetros mínimos de verificação STARK/FRI fixados por governança (para `PqHashStark`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stark_params: Option<StarkParams>,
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
