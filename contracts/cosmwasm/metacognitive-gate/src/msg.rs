use cosmwasm_schema::{cw_serde, QueryResponses};
use cosmwasm_std::Binary;

/// Mensagem de instanciação do adaptador espelho vinculado ao hub de governança EVM.
#[cw_serde]
pub struct InstantiateMsg {
    /// Identificador EIP-155 da cadeia onde reside o hub EVM autoritativo.
    pub evm_hub_chain_id: u64,
    /// Endereço canônico (`0x` + 40 hex) do contrato hub EVM autoritativo.
    pub evm_hub_contract: String,
    /// Conjunto de chaves públicas Ed25519 (32 bytes cada) dos validadores autorizados do quórum.
    pub validator_pubkeys: Vec<Binary>,
    /// Quórum mínimo M-de-N obrigatório (deve ser >= 2 e <= `validator_pubkeys.len()`).
    pub quorum_threshold: u32,
    /// Identificador inicial do modelo espelhado (bootstrap).
    pub initial_model_id: String,
    /// Endereço inicial do modelo no hub EVM.
    pub initial_model_address: String,
    /// Hash inicial dos pesos do modelo espelhado.
    pub initial_model_hash: String,
}

/// Assinatura individual Ed25519 de um validador do quórum sobre o digest do snapshot EVM.
#[cw_serde]
pub struct ValidatorSignature {
    /// Chave pública Ed25519 (32 bytes) registrada no conjunto de validadores.
    pub pubkey: Binary,
    /// Assinatura Ed25519 (64 bytes) sobre `compute_snapshot_digest(&snapshot)`.
    pub signature: Binary,
}

/// Snapshot assinado emitido pelo hub de governança EVM (`contracts/agievm/src/`).
#[cw_serde]
pub struct EvmGovernanceSnapshot {
    pub evm_hub_chain_id: u64,
    pub evm_hub_contract: String,
    /// Cadeia CosmWasm de destino (deve coincidir exatamente com `env.block.chain_id`).
    pub target_chain_id: String,
    /// Nonce estritamente monotônico do snapshot.
    pub snapshot_nonce: u64,
    pub proposal_id: String,
    pub model_name: String,
    pub model_version: String,
    pub active_model_id: String,
    pub active_model_address: String,
    pub active_model_hash: String,
    pub proof_hash: String,
    pub evm_block_number: u64,
    pub issued_at: u64,
    pub expires_at: u64,
}

#[cw_serde]
pub enum ExecuteMsg {
    /// Sincroniza um snapshot emitido pelo hub EVM, validando domínio, quórum M-de-N de
    /// assinaturas Ed25519 distintas, frescor e monotonicidade de nonce.
    SyncEvmSnapshot {
        snapshot: EvmGovernanceSnapshot,
        signatures: Vec<ValidatorSignature>,
    },
}

#[cw_serde]
#[derive(QueryResponses)]
pub enum QueryMsg {
    #[returns(ConfigResponse)]
    GetConfig {},
    #[returns(StateResponse)]
    GetState {},
    #[returns(LedgerLengthResponse)]
    GetLedgerLength {},
    #[returns(LedgerEntryResponse)]
    GetLedgerEntry { sequence: u64 },
}

/// Entrada append-only espelhando um snapshot validado do hub EVM.
#[cw_serde]
pub struct MirrorLedgerEntry {
    pub sequence: u64,
    pub snapshot_nonce: u64,
    pub proposal_id: String,
    pub model_name: String,
    pub model_version: String,
    pub active_model_id: String,
    pub active_model_address: String,
    pub active_model_hash: String,
    pub proof_hash: String,
    pub evm_block_number: u64,
    pub snapshot_digest_hex: String,
}

#[cw_serde]
pub struct ConfigResponse {
    pub evm_hub_chain_id: u64,
    pub evm_hub_contract: String,
    pub validator_pubkeys: Vec<Binary>,
    pub quorum_threshold: u32,
}

#[cw_serde]
pub struct StateResponse {
    pub active_model_id: String,
    pub active_model_address: String,
    pub active_model_hash: String,
    pub last_snapshot_nonce: u64,
    pub last_evm_block_number: u64,
    pub ledger_length: u64,
}

#[cw_serde]
pub struct LedgerLengthResponse {
    pub length: u64,
}

#[cw_serde]
pub struct LedgerEntryResponse {
    pub entry: Option<MirrorLedgerEntry>,
}
