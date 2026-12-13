use cosmwasm_std::StdError;
use thiserror::Error;

/// Erros determinísticos do contrato `ReceiptAnchor`.
#[derive(Error, Debug, PartialEq)]
pub enum ContractError {
    #[error("{0}")]
    Std(#[from] StdError),

    /// Rejeita qualquer remetente fora da allowlist `fee_pay_allowed_senders`.
    #[error("REJECTED_UNAUTHORIZED_RELAYER: remetente '{sender}' não está autorizado em fee_pay_allowed_senders")]
    UnauthorizedRelayer { sender: String },

    /// Rejeita instanciação sem ao menos um relayer autorizado (fail-closed).
    #[error("REJECTED_EMPTY_ALLOWLIST: fee_pay_allowed_senders deve conter ao menos um endereço de relayer")]
    EmptyAllowlist {},

    /// Rejeita campos obrigatórios vazios ou compostos apenas por espaços.
    #[error("REJECTED_INVALID_INPUT: campo '{field}' não pode ser vazio")]
    EmptyField { field: String },

    /// Rejeita sobrescrita de recibo já ancorado (imutabilidade WORM).
    #[error("REJECTED_DUPLICATE_RECEIPT: receipt_hash '{receipt_hash}' já foi ancorado")]
    DuplicateReceipt { receipt_hash: String },

    /// Rejeita anexação de fundos nativos em chamadas de ancoragem patrocinadas.
    #[error("REJECTED_UNEXPECTED_FUNDS: anchor_receipt não aceita fundos anexados")]
    UnexpectedFunds {},

    /// Rejeita recibos cuja assinatura secp256k1 do emissor (`ActionGate`) seja inválida ou malformada (fail-closed).
    #[error("REJECTED_INVALID_ISSUER_SIGNATURE: assinatura secp256k1 do emissor '{issuer_address}' é inválida ({reason})")]
    InvalidIssuerSignature {
        issuer_address: String,
        reason: String,
    },
}
