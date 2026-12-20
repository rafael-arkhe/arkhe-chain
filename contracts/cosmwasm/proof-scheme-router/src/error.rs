use cosmwasm_std::StdError;
use thiserror::Error;

/// Código canônico de rejeição para assinatura secp256k1 maleável (high-`s`).
pub const CODE_REJECTED_HIGH_S_SIGNATURE: &str = "REJECTED_HIGH_S_SIGNATURE";
/// Código canônico de rejeição quando o `workload_id` está ausente, inválido ou diverge
/// entre a ação, a prova ZK/PQ (`public_inputs[1]`) e a atestação TEE WAVS/SGX.
pub const CODE_REJECTED_WORKLOAD_ID_MISMATCH: &str = "REJECTED_WORKLOAD_ID_MISMATCH";

/// Erros canônicos fail-closed do adaptador espelho CosmWasm `proof-scheme-router`.
#[derive(Error, Debug, PartialEq)]
pub enum ContractError {
    #[error("{0}")]
    Std(#[from] StdError),

    #[error("REJECTED_UNAUTHORIZED: apenas a governança autorizada pode executar esta ação")]
    Unauthorized {},

    #[error("REJECTED_INVALID_EVM_HUB: configuração inválida do hub EVM ({reason})")]
    InvalidEvmHub { reason: String },

    #[error(
        "REJECTED_INVALID_SIGNER_PUBKEY: chave pública Ed25519 do hub deve ter exatamente 32 bytes"
    )]
    InvalidSignerPubkey {},

    #[error("REJECTED_OUT_OF_DOMAIN_SNAPSHOT: snapshot fora do domínio autorizado ({reason})")]
    OutOfDomainSnapshot { reason: String },

    #[error("REJECTED_INVALID_SIGNATURE: assinatura Ed25519 do snapshot inválida")]
    InvalidSignature {},

    #[error(
        "REJECTED_STALE_SNAPSHOT_NONCE: nonce {received} deve ser estritamente maior que {last}"
    )]
    StaleSnapshotNonce { last: u64, received: u64 },

    #[error("REJECTED_EXPIRED_SNAPSHOT: snapshot expirado em {expires_at} (agora: {now})")]
    ExpiredSnapshot { expires_at: u64, now: u64 },

    #[error("REJECTED_UNKNOWN_MODEL: modelo desconhecido ou não vinculado ({model_id})")]
    UnknownModel { model_id: String },

    #[error(
        "REJECTED_UNSUPPORTED_PROOF_SCHEME: esquema desconhecido ou não registrado ({scheme_id})"
    )]
    UnsupportedProofScheme { scheme_id: String },

    #[error(
        "REJECTED_DEPRECATED_PROOF_SCHEME: esquema depreciado, revogado ou expirado ({scheme_id})"
    )]
    DeprecatedProofScheme { scheme_id: String },

    #[error("REJECTED_MISSING_TEE_ATTESTATION: co-atestação TEE WAVS/SGX obrigatória ausente")]
    MissingTeeAttestation {},

    #[error("REJECTED_WORKLOAD_ID_MISMATCH: {reason}")]
    WorkloadIdMismatch { reason: String },

    #[error("REJECTED_INVALID_TEE_ATTESTATION: {reason}")]
    InvalidTeeAttestation { reason: String },

    /// Rejeita explicitamente assinaturas secp256k1 com componente `s > SECP256K1_HALF_N`
    /// estritamente antes da chamada `api.secp256k1_verify`.
    #[error("REJECTED_HIGH_S_SIGNATURE: assinatura secp256k1 do atestador WAVS/SGX '{signer}' possui s > SECP256K1_HALF_N")]
    HighSSignature { signer: String },
    #[error("REJECTED_INVALID_PROOF: {reason}")]
    InvalidProof { reason: String },

    #[error("REJECTED_INVALID_VERIFYING_KEY: {reason}")]
    InvalidVerifyingKey { reason: String },

    #[error("REJECTED_INVALID_SCHEME_POLICY: {reason}")]
    InvalidSchemePolicy { reason: String },

    #[error("BN254 exige requires_tee_co_attestation = true de forma imutável")]
    Bn254RequiresTeeCoAttestation {},
}
