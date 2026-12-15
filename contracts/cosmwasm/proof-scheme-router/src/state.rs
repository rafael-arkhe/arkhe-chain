use cosmwasm_schema::cw_serde;
use cosmwasm_std::Binary;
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

/// Chave de verificação Groth16 fixada pela governança em representação comprimida canônica (hex).
#[cw_serde]
pub struct Groth16VerifyingKeyHex {
    /// Ponto G1 `alpha1` comprimido (BN254: 32 bytes; BLS12-381: 48 bytes) em hexadecimal.
    pub alpha1_hex: String,
    /// Ponto G2 `beta2` comprimido (BN254: 64 bytes; BLS12-381: 96 bytes) em hexadecimal.
    pub beta2_hex: String,
    /// Ponto G2 `gamma2` comprimido (BN254: 64 bytes; BLS12-381: 96 bytes) em hexadecimal.
    pub gamma2_hex: String,
    /// Ponto G2 `delta2` comprimido (BN254: 64 bytes; BLS12-381: 96 bytes) em hexadecimal.
    pub delta2_hex: String,
    /// Pontos G1 `IC[0..=N]` comprimidos (mínimo 2 pontos: termo constante + entradas públicas).
    pub ic_hex: Vec<String>,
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
    /// Chave de verificação Groth16 fixada pela governança para backends BN254 e BLS12-381.
    #[serde(default)]
    pub verifying_key: Option<Groth16VerifyingKeyHex>,
}

/// Configuração global do adaptador espelho vinculado ao hub EVM.
#[cw_serde]
pub struct Config {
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
