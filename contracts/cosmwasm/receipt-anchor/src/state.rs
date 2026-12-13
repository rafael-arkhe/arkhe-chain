use cosmwasm_schema::cw_serde;
use cosmwasm_std::{Addr, Binary};
use cw_storage_plus::{Item, Map};

/// Configuração de governança, allowlists e limites de taxa do contrato (esquema v1.3).
#[cw_serde]
pub struct Config {
    /// Endereço administrativo do contrato (governança).
    pub admin: Addr,
    /// Allowlist de endereços de relayers autorizados via `x/feepay` (e futuro receptor GMP).
    pub allowed_relayers: Vec<Addr>,
    /// Allowlist de emissores `ActionGate` autorizados, normalizados como chave pública
    /// secp256k1 em hex minúsculo sem prefixo `0x` (33 bytes comprimida ou 65 bytes não comprimida).
    pub emitter_addresses: Vec<String>,
    /// Limite máximo de ancoragens por emissor em um mesmo bloco.
    pub max_anchors_per_block: u64,
    /// Limite máximo de ancoragens por emissor em um mesmo dia UTC.
    pub max_anchors_per_day: u64,
}

/// Registro persistido de um recibo ancorado on-chain (esquema v1.3).
#[cw_serde]
pub struct AnchoredReceipt {
    /// Identificador da cadeia de origem do recibo (ex.: `"arkhe-mainnet"`).
    pub source_chain: String,
    /// Hash criptográfico do recibo (chave primária de consulta).
    pub receipt_hash: String,
    /// Hash do recibo anterior na cadeia monotônica (`ZERO_BYTES32_HEX` no primeiro recibo).
    pub parent_hash: String,
    /// Número de sequência monotônico atribuído na ancoragem (1-indexed).
    pub sequence: u64,
    /// Raiz MMR (Keccak-256) resultante após a inserção deste recibo.
    pub mmr_root: String,
    /// Emissor `ActionGate` normalizado (hex da chave pública secp256k1) cuja assinatura foi verificada.
    pub emitter_address: String,
    /// Carimbo de tempo UNIX (segundos) reportado no recibo original.
    pub timestamp: u64,
    /// Timestamp do bloco Juno (segundos) em que o recibo foi ancorado.
    pub anchored_at: u64,
    /// Assinatura compacta `ECDSA_SECP256K1` de 64 bytes (`r || s`, low-`s`) verificada on-chain.
    pub signature: Binary,
}

/// Armazenamento da configuração do contrato.
pub const CONFIG: Item<Config> = Item::new("config");

/// Armazenamento do estado monotônico de sequência e MMR.
pub const ANCHOR_STATE: Item<AnchorState> = Item::new("anchor_state");

/// Picos do MMR indexados pela altura (`uint8 => bytes32`), compatíveis com `WormGraphReceiptAnchor.sol`.
pub const PEAKS: Map<u8, [u8; 32]> = Map::new("mmr_peaks");

/// Mapa de recibos ancorados indexados por `receipt_hash`.
pub const RECEIPTS: Map<&str, AnchoredReceipt> = Map::new("receipts");

/// Contagem de ancoragens por emissor e altura de bloco: `(emitter_address, block_height) -> count`.
pub const EMITTER_BLOCK_COUNTS: Map<(&str, u64), u64> = Map::new("emitter_block_counts");

/// Contagem de ancoragens por emissor e dia UTC (`block_time / 86_400`): `(emitter_address, utc_day) -> count`.
pub const EMITTER_DAY_COUNTS: Map<(&str, u64), u64> = Map::new("emitter_day_counts");
