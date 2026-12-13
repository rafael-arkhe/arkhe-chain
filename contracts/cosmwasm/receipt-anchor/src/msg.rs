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
    /// Máximo opcional de recibos por emissor por janela de rate limit (padrão: 100).
    #[serde(default)]
    pub rate_limit_max_receipts: Option<u64>,
    /// Duração opcional da janela de rate limit em segundos (padrão: 3600).
    #[serde(default)]
    pub rate_limit_window_secs: Option<u64>,
    /// Limite máximo de ancoragens por emissor em um mesmo bloco (padrão: `10`).
    #[serde(default)]
    pub max_anchors_per_block: Option<u64>,
    /// Limite máximo de ancoragens por emissor em um mesmo dia UTC (padrão: `1000`).
    #[serde(default)]
    pub max_anchors_per_day: Option<u64>,
    /// Endereço opcional pré-declarado do receptor Axelar GMP (permanece inativo até governança).
    #[serde(default)]
    pub gmp_receiver: Option<String>,
}

/// Mensagens de execução do contrato `ReceiptAnchor` (esquema v1.3).
#[cw_serde]
pub enum ExecuteMsg {
    /// Ancora um novo recibo imutável indexado por `receipt_hash`, exigindo relayer autorizado,
    /// emissor conhecido, verificação explícita `is_low_s` (`REJECTED_HIGH_S_SIGNATURE`) antes de
    /// `secp256k1_verify`, conformidade com limites de taxa por emissor (janela, bloco e dia UTC),
    /// sequência monotônica, encadeamento por `parent_hash` e atualização da raiz MMR.
    AnchorReceipt {
        source_chain: String,
        receipt_hash: String,
        timestamp: u64,
        /// Emissor `ActionGate` em hex (chave pública secp256k1 de 33 ou 65 bytes, `0x` opcional).
        emitter_address: String,
        /// Assinatura compacta `ECDSA_SECP256K1` de 64 bytes (`r || s`) com normalização low-`s` (base64 no JSON).
        signature: Binary,
    },

    /// Hook de recepção Axelar GMP (inativo por padrão até ativação via governança sem migrar estado).
    ReceiveGmpReceipt {
        source_chain: String,
        source_address: String,
        receipt_hash: String,
        timestamp: u64,
        emitter_address: String,
        signature: Binary,
    },

    /// Governança (`admin`): adiciona um relayer (ou receptor Axelar GMP) à allowlist sem migrar estado.
    AddAllowedRelayer { relayer: String },

    /// Governança (`admin`): remove um relayer da allowlist (falha fechado se deixar a lista vazia).
    RemoveAllowedRelayer { relayer: String },

    /// Governança (`admin`): configura e ativa/desativa o receptor Axelar GMP sem migrar estado.
    ConfigureGmpReceiver { gmp_receiver: String, enabled: bool },

    /// Governança (`admin`): atualiza os parâmetros de rate limit por janela fixa por emissor.
    UpdateRateLimit { max_receipts: u64, window_secs: u64 },

    /// Governança (`admin`): atualiza os limites de taxa por bloco e por dia UTC por emissor.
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

    /// Retorna o recibo ancorado para o número de sequência monotônico informado.
    #[returns(ReceiptResponse)]
    GetReceiptBySequence { sequence: u64 },

    /// Retorna o estado monotônico atual (`sequence`, `latest_receipt_hash`, `mmr_root`, `max_peak_height`).
    #[returns(AnchorStateResponse)]
    GetAnchorState {},

    /// Retorna o contador de rate limit corrente para um emissor específico.
    #[returns(IssuerRateLimitResponse)]
    GetIssuerRateLimit { emitter_address: String },

    /// Retorna a configuração atual de governança, allowlists, limites de taxa e GMP.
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
    pub rate_limit_max_receipts: u64,
    pub rate_limit_window_secs: u64,
    pub max_anchors_per_block: u64,
    pub max_anchors_per_day: u64,
    pub gmp_enabled: bool,
    pub gmp_receiver: Option<Addr>,
}
