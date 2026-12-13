use cosmwasm_schema::cw_serde;
use cosmwasm_std::{Addr, Binary};
use cw_storage_plus::{Item, Map};

/// Limite padrão de recibos por emissor por época (alinhado ao `wallet_limit = 100` do `x/feepay`).
pub const DEFAULT_MAX_RECEIPTS_PER_EPOCH: u64 = 100;
/// Duração padrão da janela de época para rate limit por emissor (1 hora).
pub const DEFAULT_EPOCH_DURATION_SECS: u64 = 3600;

/// Parâmetros obrigatórios da declaração de confiança Axelar GMP.
pub const REQUIRED_AXELAR_VALIDATOR_SET_SIZE: u32 = 50;
pub const REQUIRED_AXELAR_VOTING_MODEL: &str = "quadratic_voting";
pub const REQUIRED_AXELAR_QUORUM_NUMERATOR: u32 = 2;
pub const REQUIRED_AXELAR_QUORUM_DENOMINATOR: u32 = 3;

/// Configuração de limite de taxa por emissor em janelas de época fixas.
#[cw_serde]
pub struct RateLimitConfig {
    /// Número máximo de recibos aceitos por emissor em cada época.
    pub max_receipts_per_epoch: u64,
    /// Duração de cada época em segundos (deve ser >= 1).
    pub epoch_duration_secs: u64,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            max_receipts_per_epoch: DEFAULT_MAX_RECEIPTS_PER_EPOCH,
            epoch_duration_secs: DEFAULT_EPOCH_DURATION_SECS,
        }
    }
}

/// Declaração explícita de confiança do modelo de validadores Axelar GMP.
#[cw_serde]
pub struct AxelarTrustDeclaration {
    /// Tamanho do conjunto de validadores Axelar (obrigatório: 50).
    pub validator_set_size: u32,
    /// Modelo de ponderação de votos (obrigatório: `"quadratic_voting"`).
    pub voting_model: String,
    /// Numerador do limiar de quórum (obrigatório: 2).
    pub quorum_numerator: u32,
    /// Denominador do limiar de quórum (obrigatório: 3).
    pub quorum_denominator: u32,
    /// Identificador da cadeia Axelar (ex.: `"axelar-dojo-1"` ou `"axelar-testnet-lisbon-3"`).
    pub axelar_chain_id: String,
    /// Integração `cw-hooks` (obrigatório: `false`, neutralizado pela Proposta 380 da Juno).
    pub cw_hooks_enabled: bool,
}

/// Configuração da ponte Axelar GMP com allowlists de cadeia e contrato de origem.
#[cw_serde]
pub struct AxelarGmpConfig {
    /// Endereço receptor IBC do Axelar GMP na Juno (também sujeito à allowlist de relayers).
    pub ibc_receiver: Addr,
    /// Allowlist de cadeias de origem permitidas (ex.: `["arbitrum", "ethereum"]`).
    pub allowed_source_chains: Vec<String>,
    /// Allowlist de endereços de contratos `ActionGate` de origem normalizados em minúsculas.
    pub allowed_source_addresses: Vec<String>,
    /// Declaração de confiança verificável on-chain.
    pub trust_declaration: AxelarTrustDeclaration,
}

/// Configuração de governança, allowlists, limites de taxa e Axelar GMP do contrato.
#[cw_serde]
pub struct Config {
    /// Endereço administrativo do contrato (governança).
    pub admin: Addr,
    /// Allowlist de endereços de relayers autorizados via `x/feepay` (e futuro receptor GMP).
    pub allowed_relayers: Vec<Addr>,
    /// Allowlist de emissores `ActionGate` autorizados, normalizados como chave pública
    /// secp256k1 em hex minúsculo sem prefixo `0x` (33 bytes comprimida ou 65 bytes não comprimida).
    pub emitter_addresses: Vec<String>,
    /// Configuração de limite de taxa por emissor em janelas de época.
    pub rate_limit: RateLimitConfig,
    /// Limite máximo de ancoragens por emissor em um mesmo bloco.
    pub max_anchors_per_block: u64,
    /// Limite máximo de ancoragens por emissor em um mesmo dia UTC.
    pub max_anchors_per_day: u64,
    /// Configuração opcional da ponte Axelar GMP.
    pub axelar_gmp: Option<AxelarGmpConfig>,
}

/// Estado monotônico da cadeia de recibos e raiz MMR compatível com `WormGraphReceiptAnchor.sol`.
#[cw_serde]
pub struct AnchorState {
    /// Sequência monotônica de recibos ancorados (inicia em 0; primeiro recibo recebe 1).
    pub sequence: u64,
    /// Hash do último recibo ancorado (ou zero `0x00..00` antes do primeiro recibo).
    pub latest_receipt_hash: String,
    /// Raiz MMR determinística (keccak256 em hex com prefixo `0x`).
    pub mmr_root: String,
    /// Altura máxima dos picos ativos da MMR.
    pub max_peak_height: u8,
}

/// Registro persistido de um recibo ancorado on-chain.
#[cw_serde]
pub struct AnchoredReceipt {
    /// Identificador da cadeia de origem do recibo (ex.: `"arkhe-mainnet"` ou `"arbitrum"`).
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
    /// Identificador opcional do modelo (`modelId` de `WormGraphReceiptAnchor.sol`).
    pub model_id: Option<String>,
    /// Semente opcional de conversação (`chatSeed` de `WormGraphReceiptAnchor.sol`).
    pub chat_seed: Option<String>,
    /// Endereço do contrato `ActionGate` de origem quando entregue via Axelar GMP.
    pub axelar_source_address: Option<String>,
}

/// Armazenamento da configuração do contrato.
pub const CONFIG: Item<Config> = Item::new("config");

/// Armazenamento do estado monotônico de sequência e MMR.
pub const ANCHOR_STATE: Item<AnchorState> = Item::new("anchor_state");

/// Picos do MMR indexados pela altura (`uint8 => bytes32`), compatíveis com `WormGraphReceiptAnchor.sol`.
pub const PEAKS: Map<u8, [u8; 32]> = Map::new("mmr_peaks");

/// Mapa de recibos ancorados indexados por `receipt_hash`.
pub const RECEIPTS: Map<&str, AnchoredReceipt> = Map::new("receipts");

/// Mapa de recibos ancorados indexados por número de sequência monotônico (`1..=sequence`).
pub const RECEIPTS_BY_SEQUENCE: Map<u64, AnchoredReceipt> = Map::new("receipts_by_seq");

/// Contagem de recibos ancorados por `(emitter_address_normalizado, epoch_id)`.
pub const ISSUER_EPOCH_COUNTS: Map<(&str, u64), u64> = Map::new("issuer_epoch_counts");

/// Contagem de ancoragens por emissor e altura de bloco: `(emitter_address, block_height) -> count`.
pub const EMITTER_BLOCK_COUNTS: Map<(&str, u64), u64> = Map::new("emitter_block_counts");

/// Contagem de ancoragens por emissor e dia UTC (`block_time / 86_400`): `(emitter_address, utc_day) -> count`.
pub const EMITTER_DAY_COUNTS: Map<(&str, u64), u64> = Map::new("emitter_day_counts");
