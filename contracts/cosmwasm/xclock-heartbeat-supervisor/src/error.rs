use cosmwasm_std::StdError;
use thiserror::Error;

/// Erros do contrato supervisor Juno `x/clock` v2.
#[derive(Error, Debug, PartialEq)]
pub enum ContractError {
    #[error("{0}")]
    Std(#[from] StdError),

    #[error("hash de bloco inválido: vazio ou excede o limite de {max_len} bytes")]
    InvalidBlockHash { max_len: usize },

    #[error("altura de bloco não monotônica: recebida {provided}, última registrada {last}")]
    NonMonotonicBlockHeight { provided: u64, last: u64 },

    #[error("tempo de bloco não monotônico: recebido {provided}s, último registrado {last}s")]
    NonMonotonicBlockTime { provided: u64, last: u64 },

    #[error("limite de gás EndBlocker inválido: deve estar entre 1 e {cap} (recebido {provided})")]
    InvalidEndBlockerGasCap { provided: u64, cap: u64 },

    #[error("configuração de envelope de vivacidade inválida: max_heartbeat_ttl_secs deve ser maior que zero (recebido {max_heartbeat_ttl_secs})")]
    InvalidLivenessEnvelope { max_heartbeat_ttl_secs: u64 },

    #[error("janela da guarda de partição inválida: max_block_gap={max_block_gap} e max_time_gap_secs={max_time_gap_secs} devem ser > 0")]
    InvalidPartitionGuardWindow {
        max_block_gap: u64,
        max_time_gap_secs: u64,
    },

    #[error("supervisor em HOLD após partição OOD: recuperação explícita via SudoMsg::Unjail obrigatória (último hash liquidado: {last_settled_hash})")]
    PartitionHoldActive { last_settled_hash: String },

    #[error("re-liquidação bloqueada fail-closed: hash '{hash}' já foi liquidado anteriormente")]
    DuplicateSettledHash { hash: String },
}
