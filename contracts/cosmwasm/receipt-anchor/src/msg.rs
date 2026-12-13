use cosmwasm_schema::{cw_serde, QueryResponses};
use cosmwasm_std::{Addr, Binary};

use crate::state::{AnchoredReceipt, IssuerRateLimit};

/// Mensagem de instanciação do contrato `ReceiptAnchor` (esquema v1.3).
#[cw_serde]
pub struct InstantiateMsg {
    /// Endereço administrativo do contrato (governança).
    pub admin: String,
    /// Allowlist de endereços de relayers autorizados para execução via `x/feepay`.
    pub allowed_relayers: Vec<String>,
    /// Allowlist de emissores `ActionGate` autorizados (chave pública secp256k1 comprimida de
    /// 33 bytes ou não comprimida de 65 bytes em hex, com prefixo `0x` opcional).
    pub emitter_addresses: Vec<String>,
    /// Limite máximo de ancoragens por emissor em um mesmo bloco (padrão: `10`).
    #[serde(default)]
    pub max_anchors_per_block: Option<u64>,
    /// Limite máximo de ancoragens por emissor em um mesmo dia UTC (padrão: `1000`).
    #[serde(default)]
    pub max_anchors_per_day: Option<u64>,
}

/// Mensagens de execução do contrato `ReceiptAnchor` (esquema v1.3).
#[cw_serde]
pub enum ExecuteMsg {
    /// Ancora um novo recibo imutável indexado por `receipt_hash`, exigindo relayer autorizado,
    /// emissor conhecido, assinatura secp256k1 low-`s` válida sobre
    /// `SHA-256("{source_chain}:{receipt_hash}:{timestamp}")` e conformidade com os limites de taxa.
    AnchorReceipt {
        source_chain: String,
        receipt_hash: String,
        timestamp: u64,
        /// Emissor `ActionGate` em hex (chave pública secp256k1 de 33 ou 65 bytes, `0x` opcional).
        emitter_address: String,
        /// Assinatura compacta `ECDSA_SECP256K1` de 64 bytes (`r || s`) com normalização low-`s` (base64 no JSON).
        signature: Binary,
    },

    /// Atualiza os limites de taxa por emissor (restrito a `config.admin`).
    UpdateRateLimits {
        max_anchors_per_block: u64,
        max_anchors_per_day: u64,
    },
}

/// Mensagens de consulta do contrato `ReceiptAnchor` (esquema v1.3).
#[cw_serde]
#[derive(QueryResponses)]
pub enum QueryMsg {
    /// Retorna o recibo ancorado para o `receipt_hash` informado, ou `None` se inexistente.
    #[returns(ReceiptResponse)]
    GetReceipt { receipt_hash: String },

    /// Retorna a configuração atual (`admin`, `allowed_relayers`, `emitter_addresses` e limites de taxa).
    #[returns(ConfigResponse)]
    GetConfig {},
}

/// Resposta da consulta `GetReceipt` e `GetReceiptBySequence`.
#[cw_serde]
pub struct ReceiptResponse {
    pub receipt: Option<AnchoredReceipt>,
}

/// Resposta da consulta `GetAnchorState`.
#[cw_serde]
pub struct AnchorStateResponse {
    pub sequence: u64,
    pub latest_receipt_hash: String,
    pub mmr_root: String,
    pub max_peak_height: u8,
}

/// Resposta da consulta `GetIssuerRateLimit`.
#[cw_serde]
pub struct IssuerRateLimitResponse {
    pub emitter_address: String,
    pub state: Option<IssuerRateLimit>,
}

/// Resposta da consulta `GetConfig`.
#[cw_serde]
pub struct ConfigResponse {
    pub admin: Addr,
    pub allowed_relayers: Vec<Addr>,
    pub emitter_addresses: Vec<String>,
    pub max_anchors_per_block: u64,
    pub max_anchors_per_day: u64,
}
