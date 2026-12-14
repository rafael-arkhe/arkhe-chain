use cosmwasm_std::StdError;
use thiserror::Error;

/// Erros canônicos fail-closed do contrato CosmWasm `proof-scheme-router`.
#[derive(Error, Debug, PartialEq)]
pub enum ContractError {
    #[error("{0}")]
    Std(#[from] StdError),

    #[error("Unauthorized")]
    Unauthorized {},

    #[error("REJECTED_UNSUPPORTED_PROOF_SCHEME: esquema desconhecido ou não registrado ({scheme_id})")]
    UnsupportedProofScheme { scheme_id: String },

    #[error("REJECTED_DEPRECATED_PROOF_SCHEME: esquema depreciado, revogado ou expirado ({scheme_id})")]
    DeprecatedProofScheme { scheme_id: String },

    #[error("REJECTED_MISSING_TEE_ATTESTATION: co-atestação TEE WAVS/SGX obrigatória ausente")]
    MissingTeeAttestation {},

    #[error("REJECTED_INVALID_TEE_ATTESTATION: {reason}")]
    InvalidTeeAttestation { reason: String },

    #[error("REJECTED_INVALID_PROOF: {reason}")]
    InvalidProof { reason: String },

    #[error("REJECTED_INVALID_VERIFYING_KEY: {reason}")]
    InvalidVerifyingKey { reason: String },

    #[error("BN254 exige requires_tee_co_attestation = true de forma imutável")]
    Bn254RequiresTeeCoAttestation {},
}
