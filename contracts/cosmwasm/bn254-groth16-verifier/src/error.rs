use cosmwasm_std::StdError;
use thiserror::Error;

/// Código canônico de rejeição para assinatura secp256k1 maleável (high-`s`).
pub const CODE_REJECTED_HIGH_S_SIGNATURE: &str = "REJECTED_HIGH_S_SIGNATURE";
/// Código canônico de rejeição para esquema de prova depreciado, revogado ou expirado.
pub const CODE_REJECTED_DEPRECATED_PROOF_SCHEME: &str = "REJECTED_DEPRECATED_PROOF_SCHEME";
/// Código canônico de rejeição para esquema de prova não suportado pelo verificador BN254.
pub const CODE_REJECTED_UNSUPPORTED_PROOF_SCHEME: &str = "REJECTED_UNSUPPORTED_PROOF_SCHEME";
/// Código canônico de rejeição quando o `workload_id` está ausente, vazio, zerado ou malformado.
pub const CODE_REJECTED_MISSING_WORKLOAD_ID: &str = "REJECTED_MISSING_WORKLOAD_ID";
/// Código canônico de rejeição quando o `workload_id` diverge entre a prova BN254 e a atestação TEE.
pub const CODE_REJECTED_WORKLOAD_ID_MISMATCH: &str = "REJECTED_WORKLOAD_ID_MISMATCH";
/// Código canônico de rejeição quando `replicator_id_hash` coincide com `publisher_id_hash` (auto-atestação proibida).
pub const CODE_REJECTED_SELF_REPLICATION: &str = "REJECTED_SELF_REPLICATION";

/// Códigos de erro fail-closed do verificador CosmWasm BN254 + TEE.
#[derive(Error, Debug, PartialEq)]
pub enum ContractError {
    #[error("{0}")]
    Std(#[from] StdError),

    #[error("Não autorizado: operação restrita à governança")]
    Unauthorized {},

    #[error("REJECTED_INVALID_ZK_PROOF: chave de verificação BN254 não configurada")]
    VerifyingKeyNotConfigured {},

    #[error("REJECTED_INVALID_ZK_PROOF: chave de verificação BN254 inválida: {reason}")]
    InvalidVerifyingKey { reason: String },

    #[error("REJECTED_INVALID_ZK_PROOF: prova Groth16 BN254 inválida: {reason}")]
    InvalidZkProof { reason: String },

    #[error("REJECTED_MISSING_TEE_ATTESTATION: atestação TEE WAVS/SGX ausente")]
    MissingTeeAttestation {},

    #[error("REJECTED_MISSING_WORKLOAD_ID: workload_id ausente ou inválido: {reason}")]
    MissingWorkloadId { reason: String },

    #[error(
        "REJECTED_WORKLOAD_ID_MISMATCH: divergência de workload_id entre prova BN254 e atestação TEE: {reason}"
    )]
    WorkloadIdMismatch { reason: String },

    #[error(
        "REJECTED_SELF_REPLICATION: auto-atestação proibida: replicator_id_hash coincide com publisher_id_hash: {reason}"
    )]
    SelfReplicationForbidden { reason: String },

    /// Rejeita explicitamente assinaturas secp256k1 com componente `s > SECP256K1_HALF_N`
    /// estritamente antes da chamada `deps.api.secp256k1_verify`.
    #[error("REJECTED_HIGH_S_SIGNATURE: assinatura secp256k1 do assinante '{signer}' possui s > SECP256K1_HALF_N")]
    HighSSignature { signer: String },

    #[error("REJECTED_INVALID_TEE_ATTESTATION: atestação TEE inválida: {reason}")]
    InvalidTeeAttestation { reason: String },

    #[error("REJECTED_DEPRECATED_PROOF_SCHEME: esquema de prova '{scheme_id}' não está ativo")]
    DeprecatedProofScheme { scheme_id: String },

    #[error("REJECTED_UNSUPPORTED_PROOF_SCHEME: esquema de prova '{scheme_id}' não é suportado pelo verificador BN254")]
    UnsupportedProofScheme { scheme_id: String },

    #[error("Esquema de prova já registrado: {scheme_id}")]
    ProofSchemeAlreadyRegistered { scheme_id: String },

    #[error("Esquema de prova não encontrado ou transição inválida: {scheme_id}")]
    InvalidProofSchemeTransition { scheme_id: String },

    #[error("Orçamento de gás BN254 excedido: estimado {estimated} > limite {limit}")]
    GasBudgetExceeded { estimated: u64, limit: u64 },
}
