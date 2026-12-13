use cosmwasm_std::StdError;
use thiserror::Error;

#[derive(Error, Debug, PartialEq)]
pub enum ContractError {
    #[error("{0}")]
    Std(#[from] StdError),

    #[error("REJECTED_UNSUPPORTED_CHAIN: cadeia '{chain_id}' rejeitada; piloto restrito estritamente a 'uni-7'")]
    UnsupportedChain { chain_id: String },

    #[error("REJECTED_UNVERIFIED_CODE_ID: agent-registry possui code_id {actual}, mas o piloto exige estritamente code_id {expected}")]
    UnverifiedAgentRegistryCodeId { expected: u64, actual: u64 },

    #[error("REJECTED_EMPTY_ALLOWED_SCOPES: lista allowed_scopes não pode ser vazia")]
    EmptyAllowedScopes {},

    #[error("REJECTED_FORBIDDEN_SCOPE: escopo proibido para automodificação (MG-6): '{scope}'")]
    ForbiddenScope { scope: String },

    #[error("REJECTED_INVALID_BRIDGE_TARGET: destino EVM inválido ({reason})")]
    InvalidBridgeTarget { reason: String },

    #[error("REJECTED_UNEXPECTED_FUNDS: envio de fundos não permitido nesta operação")]
    UnexpectedFunds {},
}
