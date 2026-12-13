use cosmwasm_schema::{cw_serde, QueryResponses};
use cosmwasm_std::{Addr, Binary};

use crate::state::AnchoredReceipt;

/// Mensagem de instanciação do contrato `ReceiptAnchor`.
#[cw_serde]
pub struct InstantiateMsg {
    /// Endereço administrativo do contrato.
    pub admin: String,
    /// Lista de endereços de relayers autorizados para execução via `x/feepay`.
    pub fee_pay_allowed_senders: Vec<String>,
}

/// Mensagens de execução do contrato `ReceiptAnchor`.
#[cw_serde]
pub enum ExecuteMsg {
    /// Ancora um novo recibo imutável indexado por `receipt_hash`, exigindo assinatura secp256k1 válida do emissor (`ActionGate`).
    AnchorReceipt {
        source_chain: String,
        receipt_hash: String,
        timestamp: u64,
        /// Endereço do `ActionGate` emissor do recibo.
        issuer_address: String,
        /// Chave pública secp256k1 do emissor (codificada em base64 no JSON).
        issuer_pubkey: Binary,
        /// Assinatura secp256k1 de 64 bytes sobre `SHA-256(receipt_hash)` (codificada em base64 no JSON).
        issuer_signature: Binary,
    },
}

/// Mensagens de consulta do contrato `ReceiptAnchor`.
#[cw_serde]
#[derive(QueryResponses)]
pub enum QueryMsg {
    /// Retorna o recibo ancorado para o `receipt_hash` informado, ou `None` se inexistente.
    #[returns(ReceiptResponse)]
    GetReceipt { receipt_hash: String },

    /// Retorna a configuração atual (`admin` e `fee_pay_allowed_senders`).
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
    pub fee_pay_allowed_senders: Vec<Addr>,
}
