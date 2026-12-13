use cosmwasm_schema::cw_serde;
use cosmwasm_std::{Addr, Binary};
use cw_storage_plus::{Item, Map};

/// Limite padrão de recibos por emissor em cada janela de rate limit.
pub const DEFAULT_RATE_LIMIT_MAX_RECEIPTS: u64 = 100;

/// Duração padrão da janela de rate limit em segundos (1 hora).
pub const DEFAULT_RATE_LIMIT_WINDOW_SECS: u64 = 3_600;

/// Hash zero de 32 bytes (`bytes32(0)`) usado como `parent_hash` e `mmr_root` iniciais.
pub const ZERO_BYTES32_HEX: &str =
    "0x0000000000000000000000000000000000000000000000000000000000000000";

/// Configuração de governança, allowlists, limites de taxa e receptor Axelar GMP do contrato (esquema v1.3).
#[cw_serde]
pub struct Config {
    /// Endereço administrativo do contrato (governança).
    pub admin: Addr,
    /// Allowlist de endereços de relayers autorizados via `x/feepay` (e futuro receptor GMP).
    pub allowed_relayers: Vec<Addr>,
    /// Allowlist de emissores `ActionGate` autorizados, normalizados como chave pública
    /// secp256k1 em hex minúsculo sem prefixo `0x` (33 bytes comprimida ou 65 bytes não comprimida).
    pub emitter_addresses: Vec<String>,
    /// Máximo de recibos permitidos por emissor dentro de uma janela de rate limit.
    pub rate_limit_max_receipts: u64,
    /// Duração da janela de rate limit por emissor em segundos.
    pub rate_limit_window_secs: u64,
    /// Limite máximo de ancoragens por emissor em um mesmo bloco.
    pub max_anchors_per_block: u64,
    /// Limite máximo de ancoragens por emissor em um mesmo dia UTC.
    pub max_anchors_per_day: u64,
    /// Indica se o hook de recepção Axelar GMP está ativo (inativo por padrão até governança).
    pub gmp_enabled: bool,
    /// Endereço do contrato receptor Axelar GMP configurado via governança (quando definido).
    pub gmp_receiver: Option<Addr>,
}

/// Estado monotônico da cadeia de recibos e da árvore MMR (alinhado ao `WormGraphReceiptAnchor.sol`).
#[cw_serde]
pub struct AnchorState {
    /// Sequência monotônica atual (inicia em 0; primeiro recibo recebe sequência 1).
    pub sequence: u64,
    /// Hash do último recibo ancorado (`ZERO_BYTES32_HEX` antes do primeiro recibo).
    pub latest_receipt_hash: String,
    /// Raiz MMR determinística (Keccak-256) atual após o último recibo ancorado.
    pub mmr_root: String,
    /// Maior altura de pico presente no MMR.
    pub max_peak_height: u8,
}

/// Controle de janela fixa de rate limit por emissor (`emitter_address`).
#[cw_serde]
pub struct IssuerRateLimit {
    /// Timestamp UNIX (segundos) do início da janela corrente.
    pub window_start: u64,
    /// Quantidade de recibos ancorados pelo emissor na janela corrente.
    pub count: u64,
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

/// Índice secundário de `sequence` para `receipt_hash`.
pub const RECEIPT_HASH_BY_SEQUENCE: Map<u64, String> = Map::new("receipt_hash_by_sequence");

/// Estado de rate limit por janela fixa por emissor normalizado.
pub const ISSUER_RATE_LIMITS: Map<&str, IssuerRateLimit> = Map::new("issuer_rate_limits");

/// Contagem de ancoragens por emissor e altura de bloco: `(emitter_address, block_height) -> count`.
pub const EMITTER_BLOCK_COUNTS: Map<(&str, u64), u64> = Map::new("emitter_block_counts");

/// Contagem de ancoragens por emissor e dia UTC (`block_time / 86_400`): `(emitter_address, utc_day) -> count`.
pub const EMITTER_DAY_COUNTS: Map<(&str, u64), u64> = Map::new("emitter_day_counts");
