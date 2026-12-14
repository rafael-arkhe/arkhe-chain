use cosmwasm_schema::cw_serde;
use cosmwasm_std::{Addr, Binary};
use cw_storage_plus::{Item, Map};

pub const SCHEME_BN254_GROTH16: &str = "PROOF_SCHEME_BN254_GROTH16";
pub const SCHEME_BLS12_381_GROTH16: &str = "PROOF_SCHEME_BLS12_381_GROTH16";
pub const SCHEME_PQ_STARK_HASH: &str = "PROOF_SCHEME_PQ_STARK_HASH";

/// Estado de ciclo de vida de um esquema de prova.
#[cw_serde]
pub enum ProofSchemeStatus {
    Active,
    Deprecated,
    Revoked,
}

/// Tipo de backend verificador despachado pelo roteador CosmWasm.
#[cw_serde]
pub enum VerifierBackend {
    Bn254Groth16,
    Bls12381Groth16,
    PqHashStark,
}

/// Política de governança associada a um `proof_scheme_id`.
#[cw_serde]
pub struct ProofSchemePolicy {
    pub scheme_id: String,
    pub backend: VerifierBackend,
    pub status: ProofSchemeStatus,
    pub sunset_timestamp: u64,
    pub requires_tee_co_attestation: bool,
    pub pinned_image_id_hex: String,
    pub verifying_key: Option<Binary>,
}

/// Configuração global do roteador CosmWasm.
#[cw_serde]
pub struct Config {
    pub governance: Addr,
    pub max_tee_age_secs: u64,
    pub pinned_tee_measurements_hex: Vec<String>,
    pub authorized_tee_pubkeys_hex: Vec<String>,
}

pub const CONFIG: Item<Config> = Item::new("config");
pub const SCHEME_POLICIES: Map<&str, ProofSchemePolicy> = Map::new("scheme_policies");
pub const MODEL_SCHEMES: Map<&str, String> = Map::new("model_schemes");
