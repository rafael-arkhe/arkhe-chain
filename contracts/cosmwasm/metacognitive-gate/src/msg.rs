use cosmwasm_schema::{cw_serde, QueryResponses};
use cosmwasm_std::Binary;

/// Escala canônica de ponto fixo (1e6) em paridade com `MetacognitiveGate.sol`.
pub const FIXED_POINT_SCALE: u64 = 1_000_000;

/// Janela canônica de timelock de 48 horas (172.800 segundos) em paridade com
/// `AegisPolicyRegistry.sol::EMERGENCY_REVOKE_TIMELOCK`.
pub const EMERGENCY_REVOKE_TIMELOCK_SECS: u64 = 48 * 60 * 60;

/// Envelope canônico de revogação emergencial de skill emitido por
/// `AegisPolicyRegistry.sol::emergencyRevokeSkill` no domínio EVM.
#[cw_serde]
pub struct SkillRevocationEvent {
    /// Identificador canônico da skill revogada (`bytes32` em hex ou identificador de escopo).
    pub skill_id: String,
    /// Timestamp Unix (em segundos) em que `emergencyRevokeSkill` foi registrado na EVM.
    pub revoked_at: u64,
    /// Timestamp Unix (em segundos) de efetivação do timelock (`revoked_at + 48h`).
    pub timelock_until: u64,
    /// Hash da transação EVM (`0x` + 64 hex) que agendou a revogação emergencial.
    pub evm_tx_hash: String,
}

/// Política imutável de limiares em ponto fixo (escala 1e6) do gate (MG-6).
#[cw_serde]
pub struct GatePolicyMsg {
    pub max_delta_norm: u64,
    pub max_budget_ratio: u64,
    pub max_forgetting_tolerance: u64,
    pub max_cumulative_delta_norm: u64,
    pub delta_tolerance: u64,
    pub allowed_scopes: Vec<String>,
}

/// Proposta de transição de pesos/modelo em ponto fixo (escala 1e6) para avaliação MG-1..MG-7.
#[cw_serde]
pub struct GateProposalMsg {
    pub proposal_id: String,
    pub new_model_id: String,
    pub new_model_address: String,
    pub model_hash_before: String,
    pub model_hash_after: String,
    pub delta_norm: u64,
    pub budget_ratio: u64,
    pub forgetting_estimate: u64,
    pub target_scope: String,
    /// Pesos quantizados anteriores em escala 1e6 (`i64`) para recálculo on-chain de norma L2 (MG-1).
    pub weights_before_fp: Vec<i64>,
    /// Pesos quantizados posteriores em escala 1e6 (`i64`) para recálculo on-chain de norma L2 (MG-1).
    pub weights_after_fp: Vec<i64>,
}

/// Decisão imutável emitida pelo gate CosmWasm com `proof_hash` SHA-256 canônico (MG-7).
#[cw_serde]
pub struct GateDecisionMsg {
    pub approved: bool,
    pub status: String,
    pub recomputed_delta_norm: Option<u64>,
    pub model_hash_after: String,
    pub proof_hash: String,
}

/// Entrada append-only no ledger de decisões MG-1..MG-7 do contrato CosmWasm (MG-5/MG-7).
#[cw_serde]
pub struct GateLedgerEntry {
    pub sequence: u64,
    pub proposal_id: String,
    pub new_model_id: String,
    pub target_scope: String,
    pub model_hash_before: String,
    pub model_hash_after: String,
    pub recomputed_delta_norm: Option<u64>,
    pub approved: bool,
    pub status: String,
    pub proof_hash: String,
}

/// Mandato conjunto DAODAO + Agents DAO armazenado on-chain.
#[cw_serde]
pub struct GovernanceMandateMsg {
    pub proposal_id: String,
    pub new_model_id: String,
    pub model_hash_after: String,
    pub expires_at: u64,
    pub dao_dao_approved: bool,
    pub agents_dao_approved: bool,
    pub revoked: bool,
    pub consumed: bool,
}

/// Mensagem de instanciação do adaptador espelho e portão metacognitivo MG-1..MG-7.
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
    /// Política imutável MG-1..MG-7 (MG-6); quando ausente usa limiares padrão fail-closed.
    #[serde(default)]
    pub gate_policy: Option<GatePolicyMsg>,
    /// Endereço da autoridade DAODAO para mandato conjunto.
    #[serde(default)]
    pub dao_dao_authority: Option<String>,
    /// Endereço da autoridade Agents DAO para mandato conjunto.
    #[serde(default)]
    pub agents_dao_authority: Option<String>,
    /// Quando `true`, exige `env.block.chain_id == "uni-7"` em `EvaluateAndPromote`.
    #[serde(default)]
    pub enforce_uni7_pilot: bool,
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
    /// Registra aprovação da DAODAO para o mandato conjunto de promoção.
    ApproveMandateByDaoDao {
        proposal_id: String,
        new_model_id: String,
        model_hash_after: String,
        expires_at: u64,
    },
    /// Registra aprovação da Agents DAO para o mandato conjunto de promoção.
    ApproveMandateByAgentsDao {
        proposal_id: String,
        new_model_id: String,
        model_hash_after: String,
        expires_at: u64,
    },
    /// Revoga unilateralmente um mandato de governança por qualquer uma das duas DAOs.
    RevokeMandate { proposal_id: String },
    /// Sincroniza uma revogação emergencial de skill originada em
    /// `AegisPolicyRegistry.sol::emergencyRevokeSkill` (timelock de 48h), exigindo
    /// quórum M-de-N de assinaturas Ed25519 dos validadores autorizados.
    SyncEmergencySkillRevocation {
        event: SkillRevocationEvent,
        signatures: Vec<ValidatorSignature>,
    },
    /// Avalia uma proposta aplicando MG-1..MG-7 em ponto fixo e mandato conjunto DAODAO + Agents DAO.
    EvaluateAndPromote { proposal: GateProposalMsg },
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
    #[returns(GatePolicyResponse)]
    GetGatePolicy {},
    #[returns(GateStateResponse)]
    GetGateState {},
    #[returns(GateLedgerEntryResponse)]
    GetGateLedgerEntry { sequence: u64 },
    #[returns(MandateResponse)]
    GetMandate { proposal_id: String },
    #[returns(RevokedSkillResponse)]
    GetRevokedSkill { skill_id: String },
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

#[cw_serde]
pub struct GatePolicyResponse {
    pub policy: GatePolicyMsg,
    pub policy_hash: String,
    pub dao_dao_authority: Option<String>,
    pub agents_dao_authority: Option<String>,
    pub enforce_uni7_pilot: bool,
}

#[cw_serde]
pub struct GateStateResponse {
    pub active_model_hash: String,
    pub cumulative_delta_norm: u64,
    pub gate_ledger_length: u64,
    pub bridge_nonce: u64,
}

#[cw_serde]
pub struct GateLedgerEntryResponse {
    pub entry: Option<GateLedgerEntry>,
}

#[cw_serde]
pub struct MandateResponse {
    pub mandate: Option<GovernanceMandateMsg>,
}

#[cw_serde]
pub struct RevokedSkillResponse {
    pub revocation: Option<SkillRevocationEvent>,
    pub is_revoked: bool,
    pub pending_reconciliation: bool,
}
