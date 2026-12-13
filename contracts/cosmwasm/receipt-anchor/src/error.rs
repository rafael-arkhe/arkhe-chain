use cosmwasm_std::StdError;
use thiserror::Error;

/// Códigos canônicos de rejeição alinhados com `contracts/agievm/src/ReasonCodes.sol`.
pub mod reason_codes {
    pub const REJECTED_UNAUTHORIZED_RELAYER: &str = "REJECTED_UNAUTHORIZED_RELAYER";
    pub const REJECTED_UNAUTHORIZED_ADMIN: &str = "REJECTED_UNAUTHORIZED_ADMIN";
    pub const REJECTED_UNKNOWN_EMITTER: &str = "REJECTED_UNKNOWN_EMITTER";
    pub const REJECTED_HIGH_S_SIGNATURE: &str = "REJECTED_HIGH_S_SIGNATURE";
    pub const REJECTED_INVALID_SIGNATURE: &str = "REJECTED_INVALID_SIGNATURE";
    pub const REJECTED_RATE_LIMIT_EXCEEDED: &str = "REJECTED_RATE_LIMIT_EXCEEDED";
    pub const REJECTED_EMPTY_ALLOWLIST: &str = "REJECTED_EMPTY_ALLOWLIST";
    pub const REJECTED_EMPTY_EMITTER_ALLOWLIST: &str = "REJECTED_EMPTY_EMITTER_ALLOWLIST";
    pub const REJECTED_INVALID_EMITTER_PUBKEY: &str = "REJECTED_INVALID_EMITTER_PUBKEY";
    pub const REJECTED_INVALID_INPUT: &str = "REJECTED_INVALID_INPUT";
    pub const REJECTED_DUPLICATE_RECEIPT: &str = "REJECTED_DUPLICATE_RECEIPT";
    pub const REJECTED_UNEXPECTED_FUNDS: &str = "REJECTED_UNEXPECTED_FUNDS";
    pub const REJECTED_GMP_INACTIVE: &str = "REJECTED_GMP_INACTIVE";
    pub const REJECTED_UNAUTHORIZED_GMP_RECEIVER: &str = "REJECTED_UNAUTHORIZED_GMP_RECEIVER";
    pub const REJECTED_SPONSOR_EXHAUSTED: &str = "REJECTED_SPONSOR_EXHAUSTED";
}

/// Erros determinísticos do contrato `ReceiptAnchor`.
#[derive(Error, Debug, PartialEq)]
pub enum ContractError {
    #[error("{0}")]
    Std(#[from] StdError),

    /// Rejeita qualquer remetente fora da allowlist `allowed_relayers`.
    #[error("REJECTED_UNAUTHORIZED_RELAYER: remetente '{sender}' não está autorizado em allowed_relayers")]
    UnauthorizedRelayer { sender: String },

    /// Rejeita chamadas administrativas de contas diferentes de `config.admin`.
    #[error("REJECTED_UNAUTHORIZED_ADMIN: remetente '{sender}' não é o administrador do contrato")]
    UnauthorizedAdmin { sender: String },

    /// Rejeita qualquer emissor fora da allowlist `emitter_addresses`.
    #[error("REJECTED_UNKNOWN_EMITTER: emissor '{emitter_address}' não está autorizado em emitter_addresses")]
    UnknownEmitter { emitter_address: String },

    /// Rejeita explicitamente assinaturas secp256k1 com componente `s > SECP256K1_HALF_N`
    /// estritamente antes da chamada `deps.api.secp256k1_verify`.
    #[error("REJECTED_HIGH_S_SIGNATURE: assinatura secp256k1 do emissor '{emitter_address}' possui s > SECP256K1_HALF_N")]
    HighSSignature { emitter_address: String },

    /// Rejeita recibos cuja assinatura secp256k1 seja inválida ou malformada (fail-closed).
    #[error("REJECTED_INVALID_SIGNATURE: assinatura secp256k1 do emissor '{emitter_address}' é inválida ({reason})")]
    InvalidSignature {
        emitter_address: String,
        reason: String,
    },

    /// Rejeita ancoragem quando o emissor atinge o limite configurado por época, bloco ou dia UTC.
    #[error("REJECTED_RATE_LIMIT_EXCEEDED: emissor '{emitter_address}' atingiu o limite de {limit} ancoragens por {window}")]
    RateLimitExceeded {
        emitter_address: String,
        window: String,
        limit: u64,
    },

    /// Rejeita configuração inválida de limite de taxa.
    #[error("REJECTED_INVALID_RATE_LIMIT: configuração de rate limit inválida ({reason})")]
    InvalidRateLimit { reason: String },

    /// Rejeita chamada Axelar GMP quando a ponte não foi configurada no contrato.
    #[error("REJECTED_AXELAR_NOT_CONFIGURED: configuração Axelar GMP ausente no contrato")]
    AxelarNotConfigured {},

    /// Rejeita cadeia ou contrato de origem fora da allowlist Axelar GMP.
    #[error("REJECTED_UNAUTHORIZED_AXELAR_SOURCE: origem Axelar '{source_chain}:{source_address}' não está na allowlist")]
    UnauthorizedAxelarSource {
        source_chain: String,
        source_address: String,
    },

    /// Rejeita declaração de confiança Axelar fora dos invariantes de segurança
    /// (50 validadores, quadratic_voting, quórum 2/3 e cw_hooks desabilitado).
    #[error(
        "REJECTED_INVALID_TRUST_DECLARATION: declaração de confiança Axelar inválida ({reason})"
    )]
    InvalidTrustDeclaration { reason: String },

    /// Rejeita payload Axelar GMP malformado ou inválido.
    #[error("REJECTED_INVALID_AXELAR_PAYLOAD: payload Axelar GMP inválido ({reason})")]
    InvalidAxelarPayload { reason: String },

    /// Rejeita instanciação ou atualização sem ao menos um relayer autorizado (fail-closed).
    #[error(
        "REJECTED_EMPTY_ALLOWLIST: allowed_relayers deve conter ao menos um endereço de relayer"
    )]
    EmptyAllowlist {},

    /// Rejeita instanciação ou atualização sem ao menos um emissor autorizado (fail-closed).
    #[error("REJECTED_EMPTY_EMITTER_ALLOWLIST: emitter_addresses deve conter ao menos uma chave pública secp256k1")]
    EmptyEmitterAllowlist {},

    /// Rejeita chave pública secp256k1 malformada em `emitter_addresses`.
    #[error("REJECTED_INVALID_EMITTER_PUBKEY: chave pública secp256k1 '{emitter_address}' inválida ({reason})")]
    InvalidEmitterPubkey {
        emitter_address: String,
        reason: String,
    },

    /// Rejeita campos obrigatórios vazios ou parâmetros inválidos.
    #[error("REJECTED_INVALID_INPUT: campo '{field}' inválido ou vazio")]
    EmptyField { field: String },

    /// Rejeita sobrescrita de recibo já ancorado (imutabilidade WORM).
    #[error("REJECTED_DUPLICATE_RECEIPT: receipt_hash '{receipt_hash}' já foi ancorado")]
    DuplicateReceipt { receipt_hash: String },

    /// Rejeita anexação de fundos nativos em chamadas de ancoragem patrocinadas.
    #[error("REJECTED_UNEXPECTED_FUNDS: anchor_receipt não aceita fundos anexados")]
    UnexpectedFunds {},

    /// Rejeita chamadas ao hook Axelar GMP enquanto a ativação via governança estiver inativa.
    #[error("REJECTED_GMP_INACTIVE: receptor Axelar GMP está inativo até ativação via governança")]
    GmpInactive {},

    /// Rejeita chamadas ao hook Axelar GMP provenientes de endereço diferente de `gmp_receiver`.
    #[error("REJECTED_UNAUTHORIZED_GMP_RECEIVER: remetente '{sender}' não corresponde ao receptor GMP autorizado")]
    UnauthorizedGmpReceiver { sender: String },
}
