use cosmwasm_schema::cw_serde;
use cosmwasm_std::Addr;
use cw_storage_plus::Item;

pub use crate::msg::LivenessEnvelopeConfig;

/// Configuração imutável do supervisor `x/clock` v2.
#[cw_serde]
pub struct Config {
    pub admin: Addr,
    pub max_endblocker_gas: u64,
    pub liveness_envelope: LivenessEnvelopeConfig,
}

/// Estado compacto `O(1)` de vivacidade atualizado no `SudoMsg::ClockEndBlock` e `SudoMsg::Unjail`.
#[cw_serde]
#[derive(Default)]
pub struct HeartbeatState {
    pub tick_count: u64,
    pub last_block_height: u64,
    pub last_block_time: u64,
    pub last_hash: String,
    pub unjail_count: u64,
    pub last_unjail_height: u64,
    pub last_unjail_time: u64,
    /// Timestamp (segundos) em que o contrato entrou em estado de jail/violação de TTL até recuperação.
    pub jailed_since: Option<u64>,
    /// Indica que `SudoMsg::Unjail` foi recebido e aguarda um novo `ClockEndBlock` válido.
    pub unjail_recovery_pending: bool,
    /// Última deriva temporal OOD (em segundos) observada nos batimentos.
    pub last_ood_drift_secs: u64,
}

/// Chave curta para reduzir sobrecarga de armazenamento no caminho quente do EndBlocker.
pub const CONFIG: Item<Config> = Item::new("c");

/// Estado único de heartbeat (1 leitura + 1 gravação por tick EndBlocker).
pub const HEARTBEAT_STATE: Item<HeartbeatState> = Item::new("h");
