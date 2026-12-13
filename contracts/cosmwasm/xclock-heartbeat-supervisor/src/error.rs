use cosmwasm_std::StdError;
use thiserror::Error;

/// Erros determinísticos (fail-closed) do contrato `xclock-heartbeat-supervisor`.
#[derive(Error, Debug, PartialEq)]
pub enum ContractError {
    #[error("{0}")]
    Std(#[from] StdError),

    #[error("REJECTED_UNEXPECTED_FUNDS: este contrato não aceita fundos nativos")]
    UnexpectedFunds,

    #[error("REJECTED_INVALID_GAS_BUDGET: max_gas_budget deve estar em [1, {max}]")]
    InvalidGasBudget { max: u64 },

    #[error("REJECTED_INVALID_BLOCK_HASH: hash de bloco vazio ou acima de {max_len} bytes")]
    InvalidBlockHash { max_len: usize },

    #[error("REJECTED_COUNTER_OVERFLOW: estouro aritmético no contador monotônico")]
    CounterOverflow,
}
