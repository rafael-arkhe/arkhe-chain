use cosmwasm_schema::{cw_serde, QueryResponses};

/// Política imutável de limiares em ponto fixo (escala `1_000_000`, MG-6).
#[cw_serde]
pub struct GatePolicy {
    pub max_delta_norm: u64,
    pub max_budget_ratio: u64,
    pub max_forgetting_tolerance: u64,
    pub max_cumulative_delta_norm: u64,
    pub delta_tolerance: u64,
}

/// Proposta de transição de modelo submetida ao `MetacognitiveGate` na `uni-7`.
#[cw_serde]
pub struct TransitionProposal {
    pub proposal_id: String,
    pub agent_id: String,
    pub model_name: String,
    pub model_version: String,
    pub new_model_id: String,
    pub new_model_address: String,
    pub model_hash_before: String,
    pub model_hash_after: String,
    pub delta_norm: u64,
    pub recomputed_delta_norm: u64,
    pub budget_ratio: u64,
    pub forgetting_estimate: u64,
    pub target_scope: String,
    pub pin_version: bool,
}

/// Mensagem de instanciação estritamente vinculada ao piloto `uni-7` e `codeId 69`.
#[cw_serde]
pub struct InstantiateMsg {
    /// Deve ser estritamente `"uni-7"`; `"juno-1"` e qualquer outra cadeia falham fechado.
    pub chain_id: String,
    pub daodao_addr: String,
    pub agents_dao_addr: String,
    pub agent_registry_addr: String,
    /// Deve ser estritamente `69`.
    pub agent_registry_code_id: u64,
    pub task_ledger_escrow_addr: String,
    pub target_evm_chain_id: u64,
    pub target_evm_bridge_receiver: String,
    pub policy: GatePolicy,
    pub allowed_scopes: Vec<String>,
    pub initial_model_hash: String,
    /// Confiança mínima exigida no `agent-registry` em ponto fixo `1e6` (0 desabilita piso).
    #[serde(default)]
    pub min_agent_trust_score: u64,
    /// Escrow mínimo exigido em `task-ledger`/`escrow` (0 desabilita piso).
    #[serde(default)]
    pub min_escrow_amount: u128,
}

#[cw_serde]
pub enum ExecuteMsg {
    /// Avalia uma proposta de transição contra DAODAO, Agents DAO, `agent-registry` (`codeId 69`),
    /// `task-ledger`/`escrow` e invariantes MG-1..MG-7, emitindo payload cross-chain se aprovada.
    EvaluateAndPromote { proposal: TransitionProposal },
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
    #[returns(CrossChainPayloadResponse)]
    GetCrossChainPayload { bridge_nonce: u64 },
    #[returns(AgentGovernanceContextResponse)]
    QueryAgentGovernanceContext {
        agent_id: String,
        proposal_id: String,
    },
}

/// Decisão imutável retornada em `Response.data` e registrada no ledger (MG-7).
#[cw_serde]
pub struct GateDecision {
    pub approved: bool,
    pub status: String,
    pub recomputed_delta_norm: u64,
    pub model_hash_after: String,
    pub proof_hash: String,
    pub bridge_nonce: Option<u64>,
}

/// Registro append-only de cada avaliação processada pelo gate (MG-5/MG-7).
#[cw_serde]
pub struct LedgerEntry {
    pub sequence: u64,
    pub proposal_id: String,
    pub new_model_id: String,
    pub target_scope: String,
    pub model_hash_before: String,
    pub model_hash_after: String,
    pub recomputed_delta_norm: u64,
    pub approved: bool,
    pub status: String,
    pub proof_hash: String,
}

/// Payload canônico emitido para a ponte EVM (`Uni7BridgeReceiver.sol`).
#[cw_serde]
pub struct CrossChainPromotionPayload {
    pub source_chain_id: String,
    pub source_contract: String,
    pub target_evm_chain_id: u64,
    pub target_evm_bridge_receiver: String,
    pub bridge_nonce: u64,
    pub proposal_id: String,
    pub model_name: String,
    pub model_version: String,
    pub new_model_id: String,
    pub new_model_address: String,
    pub model_hash_before: String,
    pub model_hash_after: String,
    pub proof_hash: String,
    pub mandate_expires_at: u64,
    pub daodao_mandate_active: bool,
    pub agents_dao_mandate_active: bool,
    pub pin_version: bool,
}

#[cw_serde]
pub struct ConfigResponse {
    pub chain_id: String,
    pub daodao_addr: String,
    pub agents_dao_addr: String,
    pub agent_registry_addr: String,
    pub agent_registry_code_id: u64,
    pub task_ledger_escrow_addr: String,
    pub target_evm_chain_id: u64,
    pub target_evm_bridge_receiver: String,
    pub policy: GatePolicy,
    pub allowed_scopes: Vec<String>,
    pub policy_hash: String,
    pub min_agent_trust_score: u64,
    pub min_escrow_amount: u128,
}

#[cw_serde]
pub struct StateResponse {
    pub active_model_hash: String,
    pub cumulative_delta_norm: u64,
    pub ledger_length: u64,
    pub last_bridge_nonce: u64,
}

#[cw_serde]
pub struct LedgerLengthResponse {
    pub length: u64,
}

#[cw_serde]
pub struct LedgerEntryResponse {
    pub entry: Option<LedgerEntry>,
}

#[cw_serde]
pub struct CrossChainPayloadResponse {
    pub payload: Option<CrossChainPromotionPayload>,
}

#[cw_serde]
pub struct AgentGovernanceContextResponse {
    pub agent: AgentRegistryResponse,
    pub escrow: TaskLedgerEscrowResponse,
}

// ============================================================================
// Contratos externos consultados nativamente na Juno `uni-7`
// ============================================================================

/// Smart query enviada aos contratos DAODAO e Agents DAO na `uni-7`.
#[cw_serde]
pub enum DaoMandateQuery {
    GetMandate {
        proposal_id: String,
        model_hash_after: String,
    },
}

/// Resposta esperada de DAODAO e Agents DAO para verificação de mandato ativo.
#[cw_serde]
pub struct DaoMandateResponse {
    pub active: bool,
    pub revoked: bool,
    pub expires_at: u64,
    pub proposal_id: String,
    pub model_hash_after: String,
}

/// Smart query enviada ao contrato `agent-registry` (`codeId 69`) na `uni-7`.
#[cw_serde]
pub enum AgentRegistryQuery {
    GetAgent { agent_id: String },
}

/// Resposta esperada do contrato `agent-registry` (`codeId 69`).
#[cw_serde]
pub struct AgentRegistryResponse {
    pub agent_id: String,
    pub active: bool,
    pub revoked: bool,
    /// Confiança em ponto fixo `1_000_000` (`[0, 1_000_000]`).
    pub trust_score: u64,
    pub last_updated_at: u64,
}

/// Smart query enviada ao contrato `task-ledger`/`escrow` na `uni-7`.
#[cw_serde]
pub enum TaskLedgerEscrowQuery {
    GetEscrowStatus {
        agent_id: String,
        proposal_id: String,
    },
}

/// Resposta esperada do contrato `task-ledger`/`escrow`.
#[cw_serde]
pub struct TaskLedgerEscrowResponse {
    pub agent_id: String,
    pub proposal_id: String,
    pub escrow_amount: u128,
    pub disputed: bool,
    pub slashed: bool,
    pub active: bool,
}
