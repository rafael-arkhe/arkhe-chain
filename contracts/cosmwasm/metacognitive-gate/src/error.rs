use cosmwasm_std::StdError;
use thiserror::Error;

/// Erros canônicos fail-closed do adaptador espelho CosmWasm `metacognitive-gate`.
#[derive(Error, Debug, PartialEq)]
pub enum ContractError {
    #[error("{0}")]
    Std(#[from] StdError),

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

    #[error("REJECTED_UNEXPECTED_FUNDS: envio de fundos não permitido nesta operação")]
    UnexpectedFunds {},
}
