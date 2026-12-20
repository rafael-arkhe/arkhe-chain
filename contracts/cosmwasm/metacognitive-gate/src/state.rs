use cosmwasm_schema::cw_serde;
use cosmwasm_std::{Addr, Binary};
use cw_storage_plus::{Item, Map};

use crate::msg::{
    GateLedgerEntry, GatePolicyMsg, GovernanceMandateMsg, MirrorLedgerEntry, SkillRevocationEvent,
};

/// Configuração imutável do adaptador espelho vinculado ao hub de governança EVM.
#[cw_serde]
pub struct Config {
    pub evm_hub_chain_id: u64,
    pub evm_hub_contract: String,
    pub validator_pubkeys: Vec<Binary>,
    pub quorum_threshold: u32,
}

/// Configuração imutável do portão metacognitivo MG-1..MG-7 e autoridades dual-DAO (MG-6).
#[cw_serde]
pub struct GateConfig {
    pub policy: GatePolicyMsg,
    pub policy_hash: String,
    pub dao_dao_authority: Option<Addr>,
    pub agents_dao_authority: Option<Addr>,
    pub enforce_uni7_pilot: bool,
}

/// Estado mutável de linhagem e orçamento cumulativo do portão MG-1..MG-7.
#[cw_serde]
pub struct GateRuntimeState {
    pub active_model_hash: String,
    pub cumulative_delta_norm: u64,
    pub gate_ledger_length: u64,
    pub bridge_nonce: u64,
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

pub const GATE_CONFIG: Item<GateConfig> = Item::new("gate_config");
pub const GATE_STATE: Item<GateRuntimeState> = Item::new("gate_state");
pub const GATE_LEDGER: Map<u64, GateLedgerEntry> = Map::new("gate_ledger");
pub const CONSUMED_PROPOSALS: Map<&str, bool> = Map::new("consumed_proposals");
pub const SUPERSEDED_HASHES: Map<&str, bool> = Map::new("superseded_hashes");
pub const APPROVED_TRANSITIONS: Map<(&str, &str), bool> = Map::new("approved_transitions");
pub const REGISTERED_MODELS: Map<&str, bool> = Map::new("registered_models");
pub const MANDATES: Map<&str, GovernanceMandateMsg> = Map::new("mandates");
pub const REVOKED_SKILLS: Map<&str, SkillRevocationEvent> = Map::new("revoked_skills");
