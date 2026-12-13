use cosmwasm_schema::cw_serde;
use cosmwasm_std::{Addr, Binary};
use cw_storage_plus::{Item, Map};

/// Configuração imutável de governança e allowlist `x/feepay` do contrato.
#[cw_serde]
pub struct Config {
    /// Endereço administrativo do contrato.
    pub admin: Addr,
    /// Lista de endereços de relayers autorizados a invocar `AnchorReceipt`.
    pub fee_pay_allowed_senders: Vec<Addr>,
}

/// Registro persistido de um recibo ancorado on-chain.
#[cw_serde]
pub struct AnchoredReceipt {
    /// Identificador da cadeia de origem do recibo (ex.: `"arkhe-mainnet"`).
    pub source_chain: String,
    /// Hash criptográfico do recibo (chave primária de consulta).
    pub receipt_hash: String,
    /// Carimbo de tempo UNIX (segundos) reportado no recibo original.
    pub timestamp: u64,
    /// Endereço do emissor (`ActionGate`) cuja assinatura foi verificada.
    pub issuer_address: String,
    /// Chave pública secp256k1 do emissor (`ActionGate`) verificada on-chain.
    pub issuer_pubkey: Binary,
    /// Endereço do relayer autorizado que submeteu a ancoragem.
    pub relayer: Addr,
    /// Altura do bloco Juno em que o recibo foi ancorado.
    pub anchored_at_height: u64,
    /// Timestamp do bloco Juno (segundos) em que o recibo foi ancorado.
    pub anchored_at_time: u64,
}

/// Armazenamento da configuração do contrato.
pub const CONFIG: Item<Config> = Item::new("config");

/// Mapa de recibos ancorados indexados por `receipt_hash`.
pub const RECEIPTS: Map<&str, AnchoredReceipt> = Map::new("receipts");
