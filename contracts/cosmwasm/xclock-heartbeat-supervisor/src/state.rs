use cosmwasm_schema::cw_serde;
use cosmwasm_std::Addr;
use cw_storage_plus::Item;

/// Salto máximo nominal de altura entre ticks consecutivos antes de acionar `HOLD` fail-closed.
pub const DEFAULT_MAX_BLOCK_GAP: u64 = 100;

/// Salto máximo nominal de tempo (em segundos) entre ticks consecutivos antes de acionar `HOLD` fail-closed.
pub const DEFAULT_MAX_TIME_GAP_SECS: u64 = 600;

/// Configuração imutável do supervisor `x/clock` v2.
#[cw_serde]
pub struct Config {
    pub admin: Addr,
    pub max_endblocker_gas: u64,
}

/// Guarda `O(1)` de recuperação pós-partição assimétrica OOD e deduplicação de liquidação.
#[cw_serde]
pub struct PartitionRecoveryGuard {
    pub max_block_gap: u64,
    pub max_time_gap_secs: u64,
    pub hold_active: bool,
    pub last_settled_hash: String,
}

impl Default for PartitionRecoveryGuard {
    fn default() -> Self {
        Self {
            max_block_gap: DEFAULT_MAX_BLOCK_GAP,
            max_time_gap_secs: DEFAULT_MAX_TIME_GAP_SECS,
            hold_active: false,
            last_settled_hash: String::new(),
        }
    }
}

/// Decisão determinística da guarda `PartitionRecoveryGuard` ao avaliar um tick `ClockEndBlock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardDecision {
    /// Tick dentro da janela nominal e sem duplicidade de hash: autorizado a liquidar.
    Allow,
    /// Salto OOD assimétrico de altura ou tempo detectado: entrar em `HOLD` sem avançar liquidação.
    EnterHold { block_gap: u64, time_gap_secs: u64 },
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
    #[serde(default)]
    pub partition_guard: PartitionRecoveryGuard,
}

/// Chave curta para reduzir sobrecarga de armazenamento no caminho quente do EndBlocker.
pub const CONFIG: Item<Config> = Item::new("c");

/// Estado único de heartbeat (1 leitura + 1 gravação por tick EndBlocker).
pub const HEARTBEAT_STATE: Item<HeartbeatState> = Item::new("h");
