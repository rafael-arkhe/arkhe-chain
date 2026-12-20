use cosmwasm_std::StdError;
use thiserror::Error;

/// Código canônico de rejeição para assinatura secp256k1 maleável (high-`s`).
pub const CODE_REJECTED_HIGH_S_SIGNATURE: &str = "REJECTED_HIGH_S_SIGNATURE";
/// Código canônico de rejeição para cota excedida por emissor na época atual.
pub const CODE_REJECTED_RATE_LIMIT_EXCEEDED: &str = "REJECTED_RATE_LIMIT_EXCEEDED";
/// Código canônico de rejeição para remetente fora da allowlist `allowed_relayers`.
pub const CODE_REJECTED_UNAUTHORIZED_RELAYER: &str = "REJECTED_UNAUTHORIZED_RELAYER";
/// Código canônico de rejeição para origem Axelar GMP não autorizada.
pub const CODE_REJECTED_UNAUTHORIZED_AXELAR_SOURCE: &str = "REJECTED_UNAUTHORIZED_AXELAR_SOURCE";
/// Código canônico de rejeição para declaração de confiança Axelar inválida.
pub const CODE_REJECTED_INVALID_TRUST_DECLARATION: &str = "REJECTED_INVALID_TRUST_DECLARATION";
/// Código canônico de rejeição para evidência funcional ACAL ou disciplina epistêmica `τ` inválida.
pub const CODE_REJECTED_UNVERIFIED_EVIDENCE: &str = "REJECTED_UNVERIFIED_EVIDENCE";
/// Código canônico de rejeição para recibo de avaliação ACAL sem pré-registro válido anterior ao timestamp.
pub const CODE_REJECTED_MISSING_PREREG_COMMITMENT: &str = "REJECTED_MISSING_PREREG_COMMITMENT";
/// Código canônico de rejeição para tentativa de sobrescrever pré-registro imutável existente.
pub const CODE_REJECTED_DUPLICATE_PREREG_COMMITMENT: &str = "REJECTED_DUPLICATE_PREREG_COMMITMENT";

/// Erros determinísticos do contrato `ReceiptAnchor`.
#[derive(Error, Debug, PartialEq)]
pub enum ContractError {
    #[error("{0}")]
    Std(#[from] StdError),

    /// Rejeita qualquer remetente fora da allowlist `allowed_relayers`.
    #[error("REJECTED_UNAUTHORIZED_RELAYER: remetente '{sender}' não está autorizado em allowed_relayers")]
    UnauthorizedRelayer { sender: String },

    /// Rejeita operações administrativas de governança fora do endereço `admin`.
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

    /// Rejeita emissor que excedeu a cota de recibos configurada para a época atual.
    #[error("REJECTED_RATE_LIMIT_EXCEEDED: emissor '{emitter_address}' excedeu o limite de {limit} recibos na época {epoch}")]
    RateLimitExceeded {
        emitter_address: String,
        limit: u64,
        epoch: u64,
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
    /// (50 validadores, quadratic_voting e quórum 2/3).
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

    /// Rejeita campos obrigatórios vazios ou compostos apenas por espaços.
    #[error("REJECTED_INVALID_INPUT: campo '{field}' não pode ser vazio")]
    EmptyField { field: String },

    /// Rejeita sobrescrita de recibo já ancorado (imutabilidade WORM).
    #[error("REJECTED_DUPLICATE_RECEIPT: receipt_hash '{receipt_hash}' já foi ancorado")]
    DuplicateReceipt { receipt_hash: String },

    /// Rejeita anexação de fundos nativos em chamadas de ancoragem patrocinadas.
    #[error("REJECTED_UNEXPECTED_FUNDS: anchor_receipt não aceita fundos anexados")]
    UnexpectedFunds {},

    /// Rejeita evidência funcional ACAL ausente/inválida, violação de disciplina `τ` ou alegação fenomenal.
    #[error("REJECTED_UNVERIFIED_EVIDENCE: evidência funcional ACAL ou disciplina τ inválida ({reason})")]
    UnverifiedEvidence { reason: String },

    /// Rejeita recibo de avaliação/benchmark ACAL sem compromisso `CommitPrereg` prévio e anterior ao `timestamp`.
    #[error("REJECTED_MISSING_PREREG_COMMITMENT: pré-registro '{prereg_id}' ausente ou inválido ({reason})")]
    MissingPreregCommitment { prereg_id: String, reason: String },

    /// Rejeita sobrescrita de compromisso de pré-registro já persistido (imutabilidade WORM).
    #[error("REJECTED_DUPLICATE_PREREG_COMMITMENT: prereg_id '{prereg_id}' já foi comprometido")]
    DuplicatePreregCommitment { prereg_id: String },

    /// Rejeita parâmetros inválidos na criação de compromisso `CommitPrereg`.
    #[error("REJECTED_INVALID_PREREG_COMMITMENT: pré-registro inválido ({reason})")]
    InvalidPreregCommitment { reason: String },
}
