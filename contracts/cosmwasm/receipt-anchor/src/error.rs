use cosmwasm_std::StdError;
use thiserror::Error;

/// Erros determinísticos do contrato `ReceiptAnchor`.
#[derive(Error, Debug, PartialEq)]
pub enum ContractError {
    #[error("{0}")]
    Std(#[from] StdError),

    /// Rejeita qualquer remetente fora da allowlist `allowed_relayers`.
    #[error("REJECTED_UNAUTHORIZED_RELAYER: remetente '{sender}' não está autorizado em allowed_relayers")]
    UnauthorizedRelayer { sender: String },

    /// Rejeita qualquer emissor fora da allowlist `emitter_addresses`.
    #[error("REJECTED_UNKNOWN_EMITTER: emissor '{emitter_address}' não está autorizado em emitter_addresses")]
    UnknownEmitter { emitter_address: String },

    /// Rejeita assinaturas secp256k1 maleáveis com componente `s` alto (`s > n / 2`).
    #[error("REJECTED_HIGH_S_SIGNATURE: assinatura secp256k1 do emissor '{emitter_address}' possui componente s fora do intervalo low-s canônico")]
    HighSSignature { emitter_address: String },

    /// Rejeita recibos cuja assinatura secp256k1 seja inválida ou malformada (fail-closed).
    #[error("REJECTED_INVALID_SIGNATURE: assinatura secp256k1 do emissor '{emitter_address}' é inválida ({reason})")]
    InvalidSignature {
        emitter_address: String,
        reason: String,
    },

    /// Rejeita ancoragem quando o emissor atinge o limite configurado por bloco ou por dia UTC.
    #[error("REJECTED_RATE_LIMIT_EXCEEDED: emissor '{emitter_address}' atingiu o limite de {limit} ancoragens por {window}")]
    RateLimitExceeded {
        emitter_address: String,
        window: String,
        limit: u64,
    },

    /// Rejeita ações administrativas executadas por remetente diferente de `config.admin`.
    #[error("REJECTED_UNAUTHORIZED_ADMIN: remetente '{sender}' não é o administrador do contrato")]
    UnauthorizedAdmin { sender: String },

    /// Rejeita instanciação sem ao menos um relayer autorizado (fail-closed).
    #[error(
        "REJECTED_EMPTY_ALLOWLIST: allowed_relayers deve conter ao menos um endereço de relayer"
    )]
    EmptyAllowlist {},

    /// Rejeita instanciação sem ao menos um emissor autorizado (fail-closed).
    #[error("REJECTED_EMPTY_EMITTER_ALLOWLIST: emitter_addresses deve conter ao menos uma chave pública secp256k1")]
    EmptyEmitterAllowlist {},

    /// Rejeita chave pública secp256k1 malformada em `emitter_addresses` durante a instanciação.
    #[error("REJECTED_INVALID_EMITTER_PUBKEY: chave pública secp256k1 '{emitter_address}' inválida ({reason})")]
    InvalidEmitterPubkey {
        emitter_address: String,
        reason: String,
    },

    /// Rejeita campos obrigatórios vazios ou compostos apenas por espaços.
    #[error("REJECTED_INVALID_INPUT: campo '{field}' não pode ser vazio")]
    EmptyField { field: String },

    /// Rejeita sobrescrita de recibo já ancorado (imutabilidade WORM).
    #[error("REJECTED_DUPLICATE_RECEIPT: receipt_hash '{receipt_hash}' já foi ancorado")]
    DuplicateReceipt { receipt_hash: String },

    /// Rejeita anexação de fundos nativos em chamadas de ancoragem patrocinadas.
    #[error("REJECTED_UNEXPECTED_FUNDS: anchor_receipt não aceita fundos anexados")]
    UnexpectedFunds {},
}
