use cosmwasm_schema::cw_serde;
use cosmwasm_std::Addr;
use cw_storage_plus::Item;

/// Teto canônico de gás do EndBlocker Juno `x/clock` v2 (100.000 gas/contrato).
pub const JUNO_XCLOCK_MAX_GAS: u64 = 100_000;

/// Limite superior de bytes para o hash de bloco recebido em `SudoMsg::ClockEndBlock`.
pub const MAX_BLOCK_HASH_LEN: usize = 128;

/// Configuração estática gravada na instanciação do contrato.
#[cw_serde]
pub struct Config {
    pub admin: Addr,
    pub max_gas_budget: u64,
}

/// Estado mínimo de heartbeat atualizado em escrita única `O(1)` no EndBlocker.
#[cw_serde]
#[derive(Default)]
pub struct HeartbeatState {
    pub tick_count: u64,
    pub last_block_height: u64,
    pub last_block_time: u64,
    pub last_hash: String,
}

/// Telemetria de recuperação via `SudoMsg::Unjail {}`.
#[cw_serde]
#[derive(Default)]
pub struct UnjailState {
    pub unjail_count: u64,
    pub last_unjail_height: u64,
    pub last_unjail_time: u64,
}

pub const CONFIG: Item<Config> = Item::new("cfg");
pub const HEARTBEAT_STATE: Item<HeartbeatState> = Item::new("hb");
pub const UNJAIL_STATE: Item<UnjailState> = Item::new("uj");
