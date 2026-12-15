use cosmwasm_schema::cw_serde;
use cosmwasm_std::Binary;
use cw_storage_plus::{Item, Map};

use crate::msg::MirrorLedgerEntry;

/// Configuração imutável do adaptador espelho vinculado ao hub de governança EVM.
#[cw_serde]
pub struct Config {
    pub evm_hub_chain_id: u64,
    pub evm_hub_contract: String,
    pub validator_pubkeys: Vec<Binary>,
    pub quorum_threshold: u32,
}

/// Estado espelhado mais recente sincronizado a partir do hub EVM.
#[cw_serde]
pub struct MirrorState {
    pub active_model_id: String,
    pub active_model_address: String,
    pub active_model_hash: String,
    pub last_snapshot_nonce: u64,
    pub last_evm_block_number: u64,
    pub ledger_length: u64,
}

pub const CONFIG: Item<Config> = Item::new("config");
pub const MIRROR_STATE: Item<MirrorState> = Item::new("mirror_state");
pub const LEDGER: Map<u64, MirrorLedgerEntry> = Map::new("ledger");
