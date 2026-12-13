use cosmwasm_schema::cw_serde;
use cosmwasm_std::Addr;
use cw_storage_plus::{Item, Map};

use crate::msg::{CrossChainPromotionPayload, GatePolicy, LedgerEntry};

#[cw_serde]
pub struct Config {
    pub chain_id: String,
    pub daodao_addr: Addr,
    pub agents_dao_addr: Addr,
    pub agent_registry_addr: Addr,
    pub agent_registry_code_id: u64,
    pub task_ledger_escrow_addr: Addr,
    pub target_evm_chain_id: u64,
    pub target_evm_bridge_receiver: String,
    pub policy: GatePolicy,
    pub allowed_scopes: Vec<String>,
    pub policy_hash: String,
    pub min_agent_trust_score: u64,
    pub min_escrow_amount: u128,
}

#[cw_serde]
pub struct GateState {
    pub active_model_hash: String,
    pub cumulative_delta_norm: u64,
    pub ledger_length: u64,
    pub last_bridge_nonce: u64,
}

pub const CONFIG: Item<Config> = Item::new("config");
pub const GATE_STATE: Item<GateState> = Item::new("gate_state");

pub const CONSUMED_PROPOSALS: Map<&str, bool> = Map::new("consumed_proposals");
pub const SUPERSEDED_HASHES: Map<&str, bool> = Map::new("superseded_hashes");
pub const APPROVED_TRANSITIONS: Map<(&str, &str), bool> = Map::new("approved_transitions");
pub const REGISTERED_MODEL_IDS: Map<&str, bool> = Map::new("registered_model_ids");

pub const LEDGER: Map<u64, LedgerEntry> = Map::new("ledger");
pub const BRIDGE_MESSAGES: Map<u64, CrossChainPromotionPayload> = Map::new("bridge_messages");
