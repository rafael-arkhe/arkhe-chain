use cosmwasm_schema::{cw_serde, QueryResponses};
use cosmwasm_std::{Addr, Binary};

use crate::state::AnchoredReceipt;

/// Mensagem de instanciação do contrato `ReceiptAnchor` (esquema v1.2).
#[cw_serde]
pub struct InstantiateMsg {
    /// Endereço administrativo do contrato.
    pub admin: String,
    /// Allowlist de endereços de relayers autorizados para execução via `x/feepay`.
    pub allowed_relayers: Vec<String>,
    /// Allowlist de emissores `ActionGate` autorizados (chave pública secp256k1 comprimida de
    /// 33 bytes ou não comprimida de 65 bytes em hex, com prefixo `0x` opcional).
    pub emitter_addresses: Vec<String>,
}

/// Mensagens de execução do contrato `ReceiptAnchor` (esquema v1.2).
#[cw_serde]
pub enum ExecuteMsg {
    /// Ancora um novo recibo imutável indexado por `receipt_hash`, exigindo relayer autorizado,
    /// emissor conhecido e assinatura secp256k1 low-`s` válida sobre
    /// `SHA-256("{source_chain}:{receipt_hash}:{timestamp}")`.
    AnchorReceipt {
        source_chain: String,
        receipt_hash: String,
        timestamp: u64,
        /// Emissor `ActionGate` em hex (chave pública secp256k1 de 33 ou 65 bytes, `0x` opcional).
        emitter_address: String,
        /// Assinatura compacta `ECDSA_SECP256K1` de 64 bytes (`r || s`) com normalização low-`s` (base64 no JSON).
        signature: Binary,
    },
}

/// Mensagens de consulta do contrato `ReceiptAnchor` (esquema v1.2).
#[cw_serde]
#[derive(QueryResponses)]
pub enum QueryMsg {
    /// Retorna o recibo ancorado para o `receipt_hash` informado, ou `None` se inexistente.
    #[returns(ReceiptResponse)]
    GetReceipt { receipt_hash: String },

    /// Retorna a configuração atual (`admin`, `allowed_relayers` e `emitter_addresses`).
    #[returns(ConfigResponse)]
    GetConfig {},
}

/// Resposta da consulta `GetReceipt`.
#[cw_serde]
pub struct ReceiptResponse {
    pub receipt: Option<AnchoredReceipt>,
}

/// Resposta da consulta `GetConfig`.
#[cw_serde]
pub struct ConfigResponse {
    pub admin: Addr,
    pub allowed_relayers: Vec<Addr>,
    pub emitter_addresses: Vec<String>,
}
