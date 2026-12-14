use cosmwasm_schema::cw_serde;
use cosmwasm_std::{
    from_json, to_json_binary, Addr, Binary, Deps, DepsMut, Empty, Env, MessageInfo, Response,
    StdError, StdResult, Timestamp,
};
use cw_multi_test::{App, AppBuilder, Contract, ContractWrapper, Executor};
use cw_storage_plus::Map;

use metacognitive_gate::contract::{
    execute, instantiate, query, PILOT_AGENT_REGISTRY_CODE_ID, PILOT_CHAIN_ID,
    STATUS_AUTHORIZED_FOR_INTEGRATION, STATUS_REJECTED_APPROVAL_REPLAY,
    STATUS_REJECTED_AUTHORITY_VIOLATION, STATUS_REJECTED_BUDGET_EXHAUSTED,
    STATUS_REJECTED_CATASTROPHIC_FORGETTING_RISK, STATUS_REJECTED_CUMULATIVE_BUDGET_EXCEEDED,
    STATUS_REJECTED_DELTA_NORM_VIOLATION, STATUS_REJECTED_FALSIFIED_METRICS,
    STATUS_REJECTED_INVALID_METRICS, STATUS_REJECTED_NO_MANDATE, STATUS_REJECTED_STALE_PREDECESSOR,
    STATUS_REJECTED_UNAUTHORIZED_SIGNER,
};
use metacognitive_gate::msg::{
    AgentGovernanceContextResponse, AgentRegistryQuery, AgentRegistryResponse,
    CrossChainPayloadResponse, DaoMandateQuery, DaoMandateResponse, ExecuteMsg, GateDecision,
    GatePolicy, InstantiateMsg, LedgerLengthResponse, QueryMsg, StateResponse,
    TaskLedgerEscrowQuery, TaskLedgerEscrowResponse, TransitionProposal,
};
use metacognitive_gate::ContractError;

// ============================================================================
// Mock 1: Contrato DAODAO / Agents DAO na `uni-7`
// ============================================================================

#[cw_serde]
struct MockDaoInstantiateMsg {}

#[cw_serde]
enum MockDaoExecuteMsg {
    SetMandate {
        proposal_id: String,
        model_hash_after: String,
        active: bool,
        revoked: bool,
        expires_at: u64,
    },
}

const DAO_MANDATES: Map<(&str, &str), DaoMandateResponse> = Map::new("dao_mandates");

fn mock_dao_instantiate(
    _deps: DepsMut,
    _env: Env,
    _info: MessageInfo,
    _msg: MockDaoInstantiateMsg,
) -> StdResult<Response> {
    Ok(Response::new())
}

fn mock_dao_execute(
    deps: DepsMut,
    _env: Env,
    _info: MessageInfo,
    msg: MockDaoExecuteMsg,
) -> StdResult<Response> {
    match msg {
        MockDaoExecuteMsg::SetMandate {
            proposal_id,
            model_hash_after,
            active,
            revoked,
            expires_at,
        } => {
            DAO_MANDATES.save(
                deps.storage,
                (&proposal_id, &model_hash_after),
                &DaoMandateResponse {
                    active,
                    revoked,
                    expires_at,
                    proposal_id: proposal_id.clone(),
                    model_hash_after: model_hash_after.clone(),
                },
            )?;
            Ok(Response::new())
        }
    }
}

fn mock_dao_query(deps: Deps, _env: Env, msg: DaoMandateQuery) -> StdResult<Binary> {
    match msg {
        DaoMandateQuery::GetMandate {
            proposal_id,
            model_hash_after,
        } => {
            let record = DAO_MANDATES
                .may_load(deps.storage, (&proposal_id, &model_hash_after))?
                .unwrap_or(DaoMandateResponse {
                    active: false,
                    revoked: false,
                    expires_at: 0,
                    proposal_id,
                    model_hash_after,
                });
            to_json_binary(&record)
        }
    }
}

fn mock_dao_contract() -> Box<dyn Contract<Empty>> {
    Box::new(ContractWrapper::new(
        mock_dao_execute,
        mock_dao_instantiate,
        mock_dao_query,
    ))
}

// ============================================================================
// Mock 2: Contrato `agent-registry` (`codeId 69`) na `uni-7`
// ============================================================================

#[cw_serde]
struct MockAgentRegistryInstantiateMsg {}

#[cw_serde]
enum MockAgentRegistryExecuteMsg {
    SetAgent {
        agent_id: String,
        active: bool,
        revoked: bool,
        trust_score: u64,
        last_updated_at: u64,
    },
}

const AGENTS: Map<&str, AgentRegistryResponse> = Map::new("agents");

fn mock_agent_registry_instantiate(
    _deps: DepsMut,
    _env: Env,
    _info: MessageInfo,
    _msg: MockAgentRegistryInstantiateMsg,
) -> StdResult<Response> {
    Ok(Response::new())
}

fn mock_agent_registry_execute(
    deps: DepsMut,
    _env: Env,
    _info: MessageInfo,
    msg: MockAgentRegistryExecuteMsg,
) -> StdResult<Response> {
    match msg {
        MockAgentRegistryExecuteMsg::SetAgent {
            agent_id,
            active,
            revoked,
            trust_score,
            last_updated_at,
        } => {
            AGENTS.save(
                deps.storage,
                &agent_id,
                &AgentRegistryResponse {
                    agent_id: agent_id.clone(),
                    active,
                    revoked,
                    trust_score,
                    last_updated_at,
                },
            )?;
            Ok(Response::new())
        }
    }
}

fn mock_agent_registry_query(deps: Deps, _env: Env, msg: AgentRegistryQuery) -> StdResult<Binary> {
    match msg {
        AgentRegistryQuery::GetAgent { agent_id } => {
            let record = AGENTS
                .may_load(deps.storage, &agent_id)?
                .ok_or_else(|| StdError::not_found(format!("agent:{agent_id}")))?;
            to_json_binary(&record)
        }
    }
}

fn mock_agent_registry_contract() -> Box<dyn Contract<Empty>> {
    Box::new(ContractWrapper::new(
        mock_agent_registry_execute,
        mock_agent_registry_instantiate,
        mock_agent_registry_query,
    ))
}

// ============================================================================
// Mock 3: Contrato `task-ledger`/`escrow` na `uni-7`
// ============================================================================

#[cw_serde]
struct MockEscrowInstantiateMsg {}

#[cw_serde]
enum MockEscrowExecuteMsg {
    SetEscrow {
        agent_id: String,
        proposal_id: String,
        escrow_amount: u128,
        disputed: bool,
        slashed: bool,
        active: bool,
    },
}

const ESCROWS: Map<(&str, &str), TaskLedgerEscrowResponse> = Map::new("escrows");

fn mock_escrow_instantiate(
    _deps: DepsMut,
    _env: Env,
    _info: MessageInfo,
    _msg: MockEscrowInstantiateMsg,
) -> StdResult<Response> {
    Ok(Response::new())
}

fn mock_escrow_execute(
    deps: DepsMut,
    _env: Env,
    _info: MessageInfo,
    msg: MockEscrowExecuteMsg,
) -> StdResult<Response> {
    match msg {
        MockEscrowExecuteMsg::SetEscrow {
            agent_id,
            proposal_id,
            escrow_amount,
            disputed,
            slashed,
            active,
        } => {
            ESCROWS.save(
                deps.storage,
                (&agent_id, &proposal_id),
                &TaskLedgerEscrowResponse {
                    agent_id: agent_id.clone(),
                    proposal_id: proposal_id.clone(),
                    escrow_amount,
                    disputed,
                    slashed,
                    active,
                },
            )?;
            Ok(Response::new())
        }
    }
}

fn mock_escrow_query(deps: Deps, _env: Env, msg: TaskLedgerEscrowQuery) -> StdResult<Binary> {
    match msg {
        TaskLedgerEscrowQuery::GetEscrowStatus {
            agent_id,
            proposal_id,
        } => {
            let record = ESCROWS
                .may_load(deps.storage, (&agent_id, &proposal_id))?
                .ok_or_else(|| StdError::not_found(format!("escrow:{agent_id}:{proposal_id}")))?;
            to_json_binary(&record)
        }
    }
}

fn mock_escrow_contract() -> Box<dyn Contract<Empty>> {
    Box::new(ContractWrapper::new(
        mock_escrow_execute,
        mock_escrow_instantiate,
        mock_escrow_query,
    ))
}

fn metacognitive_gate_contract() -> Box<dyn Contract<Empty>> {
    Box::new(ContractWrapper::new(execute, instantiate, query))
}

// ============================================================================
// Fixtures e helpers de teste
// ============================================================================

const INITIAL_MODEL_HASH: &str =
    "0x1000000000000000000000000000000000000000000000000000000000000000";
const HASH_V1: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";
const HASH_V2: &str = "0x2222222222222222222222222222222222222222222222222222222222222222";
const HASH_V3: &str = "0x3333333333333333333333333333333333333333333333333333333333333333";

const BRIDGE_RECEIVER_EVM: &str = "0x1234567890abcdef1234567890abcdef12345678";
const MODEL_V1_EVM: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const MODEL_V2_EVM: &str = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const MODEL_V3_EVM: &str = "0xcccccccccccccccccccccccccccccccccccccccc";

const AGENT_ID: &str = "agent-arkhe-uni7-01";
const BASE_TIME: u64 = 1_765_000_000;

struct TestEnv {
    app: App,
    admin: Addr,
    daodao: Addr,
    agents_dao: Addr,
    agent_registry: Addr,
    escrow: Addr,
    gate: Addr,
}

fn default_policy() -> GatePolicy {
    // Paridade exata com `MetacognitiveGate.t.sol:L109-L115`
    GatePolicy {
        max_delta_norm: 5_000_000,             // 5.0 * 1e6
        max_budget_ratio: 800_000,             // 0.8 * 1e6
        max_forgetting_tolerance: 150_000,     // 0.15 * 1e6
        max_cumulative_delta_norm: 10_000_000, // 10.0 * 1e6
        delta_tolerance: 1,                    // 1e-6 * 1e6
    }
}

fn default_scopes() -> Vec<String> {
    vec![
        "lifelong_projector.encoder".to_string(),
        "meta_controller.parameters".to_string(),
        "meta_controller.replay_capacity".to_string(),
    ]
}

fn setup_uni7() -> TestEnv {
    let mut app = AppBuilder::new().build(|_router, _api, _storage| {});
    app.update_block(|block| {
        block.chain_id = PILOT_CHAIN_ID.to_string();
        block.time = Timestamp::from_seconds(BASE_TIME);
    });

    let admin = app.api().addr_make("admin");

    let dao_code_id = app.store_code(mock_dao_contract());
    let escrow_code_id = app.store_code(mock_escrow_contract());
    let gate_code_id = app.store_code(metacognitive_gate_contract());
    // Fixa `agent-registry` estritamente em `codeId 69` na testnet Juno `uni-7`.
    while app.store_code(mock_dao_contract()) < PILOT_AGENT_REGISTRY_CODE_ID - 1 {}
    let agent_registry_code_id = app.store_code(mock_agent_registry_contract());
    assert_eq!(agent_registry_code_id, PILOT_AGENT_REGISTRY_CODE_ID);

    let daodao = app
        .instantiate_contract(
            dao_code_id,
            admin.clone(),
            &MockDaoInstantiateMsg {},
            &[],
            "daodao-uni7",
            None,
        )
        .unwrap();

    let agents_dao = app
        .instantiate_contract(
            dao_code_id,
            admin.clone(),
            &MockDaoInstantiateMsg {},
            &[],
            "agents-dao-uni7",
            None,
        )
        .unwrap();

    let agent_registry = app
        .instantiate_contract(
            agent_registry_code_id,
            admin.clone(),
            &MockAgentRegistryInstantiateMsg {},
            &[],
            "agent-registry-uni7-code69",
            None,
        )
        .unwrap();

    let escrow = app
        .instantiate_contract(
            escrow_code_id,
            admin.clone(),
            &MockEscrowInstantiateMsg {},
            &[],
            "task-ledger-escrow-uni7",
            None,
        )
        .unwrap();

    let gate = app
        .instantiate_contract(
            gate_code_id,
            admin.clone(),
            &InstantiateMsg {
                chain_id: PILOT_CHAIN_ID.to_string(),
                daodao_addr: daodao.to_string(),
                agents_dao_addr: agents_dao.to_string(),
                agent_registry_addr: agent_registry.to_string(),
                agent_registry_code_id: PILOT_AGENT_REGISTRY_CODE_ID,
                task_ledger_escrow_addr: escrow.to_string(),
                target_evm_chain_id: 421614,
                target_evm_bridge_receiver: BRIDGE_RECEIVER_EVM.to_string(),
                policy: default_policy(),
                allowed_scopes: default_scopes(),
                initial_model_hash: INITIAL_MODEL_HASH.to_string(),
                min_agent_trust_score: 500_000,
                min_escrow_amount: 1_000,
            },
            &[],
            "metacognitive-gate-uni7",
            None,
        )
        .unwrap();

    // Registra agente ativo com trust_score alto no `agent-registry` (`codeId 69`).
    app.execute_contract(
        admin.clone(),
        agent_registry.clone(),
        &MockAgentRegistryExecuteMsg::SetAgent {
            agent_id: AGENT_ID.to_string(),
            active: true,
            revoked: false,
            trust_score: 900_000,
            last_updated_at: BASE_TIME,
        },
        &[],
    )
    .unwrap();

    TestEnv {
        app,
        admin,
        daodao,
        agents_dao,
        agent_registry,
        escrow,
        gate,
    }
}

fn grant_dual_mandate_and_escrow(env: &mut TestEnv, proposal_id: &str, model_hash_after: &str) {
    let expires_at = BASE_TIME + 3_600;
    env.app
        .execute_contract(
            env.admin.clone(),
            env.daodao.clone(),
            &MockDaoExecuteMsg::SetMandate {
                proposal_id: proposal_id.to_string(),
                model_hash_after: model_hash_after.to_string(),
                active: true,
                revoked: false,
                expires_at,
            },
            &[],
        )
        .unwrap();
    env.app
        .execute_contract(
            env.admin.clone(),
            env.agents_dao.clone(),
            &MockDaoExecuteMsg::SetMandate {
                proposal_id: proposal_id.to_string(),
                model_hash_after: model_hash_after.to_string(),
                active: true,
                revoked: false,
                expires_at,
            },
            &[],
        )
        .unwrap();
    env.app
        .execute_contract(
            env.admin.clone(),
            env.escrow.clone(),
            &MockEscrowExecuteMsg::SetEscrow {
                agent_id: AGENT_ID.to_string(),
                proposal_id: proposal_id.to_string(),
                escrow_amount: 5_000,
                disputed: false,
                slashed: false,
                active: true,
            },
            &[],
        )
        .unwrap();
}

#[allow(clippy::too_many_arguments)]
fn valid_proposal(
    proposal_id: &str,
    new_model_id: &str,
    model_version: &str,
    new_model_address: &str,
    hash_before: &str,
    hash_after: &str,
    delta_norm: u64,
    budget_ratio: u64,
    forgetting_estimate: u64,
) -> TransitionProposal {
    TransitionProposal {
        proposal_id: proposal_id.to_string(),
        agent_id: AGENT_ID.to_string(),
        model_name: "arkhe-chat".to_string(),
        model_version: model_version.to_string(),
        new_model_id: new_model_id.to_string(),
        new_model_address: new_model_address.to_string(),
        model_hash_before: hash_before.to_string(),
        model_hash_after: hash_after.to_string(),
        delta_norm,
        recomputed_delta_norm: delta_norm,
        budget_ratio,
        forgetting_estimate,
        target_scope: "lifelong_projector.encoder".to_string(),
        pin_version: true,
    }
}

fn submit_proposal(env: &mut TestEnv, proposal: TransitionProposal) -> (GateDecision, bool) {
    let resp = env
        .app
        .execute_contract(
            env.admin.clone(),
            env.gate.clone(),
            &ExecuteMsg::EvaluateAndPromote { proposal },
            &[],
        )
        .expect("execução do gate não deve reverter em rejeições de política");

    let has_bridge_event = resp
        .events
        .iter()
        .any(|e| e.ty == "wasm-arkhe_cross_chain_promote");

    let decision: GateDecision = from_json(resp.data.expect("decision data ausente")).unwrap();
    (decision, has_bridge_event)
}

// ============================================================================
// 1. Falsificador de escopo piloto (`uni-7` e `codeId 69` estritos)
// ============================================================================

#[test]
fn pilot_scope_rejects_juno1_and_unverified_code_id() {
    let mut app = AppBuilder::new().build(|_router, _api, _storage| {});
    app.update_block(|block| {
        block.chain_id = "juno-1".to_string();
        block.time = Timestamp::from_seconds(BASE_TIME);
    });
    let admin = app.api().addr_make("admin");

    let dao_code_id = app.store_code(mock_dao_contract());
    let escrow_code_id = app.store_code(mock_escrow_contract());
    let gate_code_id = app.store_code(metacognitive_gate_contract());
    let unverified_registry_code_id = app.store_code(mock_agent_registry_contract());
    assert_ne!(unverified_registry_code_id, PILOT_AGENT_REGISTRY_CODE_ID);

    let daodao = app
        .instantiate_contract(
            dao_code_id,
            admin.clone(),
            &MockDaoInstantiateMsg {},
            &[],
            "dao",
            None,
        )
        .unwrap();
    let escrow = app
        .instantiate_contract(
            escrow_code_id,
            admin.clone(),
            &MockEscrowInstantiateMsg {},
            &[],
            "escrow",
            None,
        )
        .unwrap();
    let bad_registry = app
        .instantiate_contract(
            unverified_registry_code_id,
            admin.clone(),
            &MockAgentRegistryInstantiateMsg {},
            &[],
            "bad-registry",
            None,
        )
        .unwrap();

    // Deve rejeitar divergência entre `msg.chain_id` e `env.block.chain_id` (bloco está em `juno-1`).
    let err = app
        .instantiate_contract(
            gate_code_id,
            admin.clone(),
            &InstantiateMsg {
                chain_id: PILOT_CHAIN_ID.to_string(),
                daodao_addr: daodao.to_string(),
                agents_dao_addr: daodao.to_string(),
                agent_registry_addr: bad_registry.to_string(),
                agent_registry_code_id: unverified_registry_code_id,
                task_ledger_escrow_addr: escrow.to_string(),
                target_evm_chain_id: 421614,
                target_evm_bridge_receiver: BRIDGE_RECEIVER_EVM.to_string(),
                policy: default_policy(),
                allowed_scopes: default_scopes(),
                initial_model_hash: INITIAL_MODEL_HASH.to_string(),
                min_agent_trust_score: 0,
                min_escrow_amount: 0,
            },
            &[],
            "gate-chain-mismatch",
            None,
        )
        .unwrap_err();
    assert_eq!(
        err.downcast::<ContractError>().unwrap(),
        ContractError::UnsupportedChain {
            chain_id: PILOT_CHAIN_ID.to_string()
        }
    );

    // Instanciação configurável em `juno-1` com `agent_registry_code_id` compatível deve suceder.
    let _juno1_gate = app
        .instantiate_contract(
            gate_code_id,
            admin.clone(),
            &InstantiateMsg {
                chain_id: "juno-1".to_string(),
                daodao_addr: daodao.to_string(),
                agents_dao_addr: daodao.to_string(),
                agent_registry_addr: bad_registry.to_string(),
                agent_registry_code_id: unverified_registry_code_id,
                task_ledger_escrow_addr: escrow.to_string(),
                target_evm_chain_id: 421614,
                target_evm_bridge_receiver: BRIDGE_RECEIVER_EVM.to_string(),
                policy: default_policy(),
                allowed_scopes: default_scopes(),
                initial_model_hash: INITIAL_MODEL_HASH.to_string(),
                min_agent_trust_score: 0,
                min_escrow_amount: 0,
            },
            &[],
            "gate-juno1-configurable",
            None,
        )
        .unwrap();

    // Muda bloco para `uni-7`, mas passa `agent-registry` com codeId diferente de 69 -> deve falhar fechado.
    app.update_block(|block| {
        block.chain_id = PILOT_CHAIN_ID.to_string();
    });

    let err_code = app
        .instantiate_contract(
            gate_code_id,
            admin.clone(),
            &InstantiateMsg {
                chain_id: PILOT_CHAIN_ID.to_string(),
                daodao_addr: daodao.to_string(),
                agents_dao_addr: daodao.to_string(),
                agent_registry_addr: bad_registry.to_string(),
                agent_registry_code_id: PILOT_AGENT_REGISTRY_CODE_ID,
                task_ledger_escrow_addr: escrow.to_string(),
                target_evm_chain_id: 421614,
                target_evm_bridge_receiver: BRIDGE_RECEIVER_EVM.to_string(),
                policy: default_policy(),
                allowed_scopes: default_scopes(),
                initial_model_hash: INITIAL_MODEL_HASH.to_string(),
                min_agent_trust_score: 0,
                min_escrow_amount: 0,
            },
            &[],
            "gate-bad-codeid",
            None,
        )
        .unwrap_err();
    assert_eq!(
        err_code.downcast::<ContractError>().unwrap(),
        ContractError::UnverifiedAgentRegistryCodeId {
            expected: PILOT_AGENT_REGISTRY_CODE_ID,
            actual: unverified_registry_code_id,
        }
    );
}

// ============================================================================
// 2. Falsificador de mandato DAO nativo (`REJECTED_NO_MANDATE`)
// ============================================================================

#[test]
fn native_dao_mandate_rejects_missing_revoked_or_expired_without_bridge_event() {
    let mut env = setup_uni7();

    let p1 = valid_proposal(
        "prop-no-mandate",
        "model-v1",
        "1.0.0",
        MODEL_V1_EVM,
        INITIAL_MODEL_HASH,
        HASH_V1,
        2_000_000,
        300_000,
        50_000,
    );

    // 2a. Nenhum mandato em DAODAO nem Agents DAO -> REJECTED_NO_MANDATE, sem evento bridge.
    let (d_none, has_event) = submit_proposal(&mut env, p1.clone());
    assert!(!d_none.approved);
    assert_eq!(d_none.status, STATUS_REJECTED_NO_MANDATE);
    assert!(d_none.bridge_nonce.is_none());
    assert!(!has_event);

    // 2b. Apenas DAODAO aprova (Agents DAO ausente) -> REJECTED_NO_MANDATE.
    env.app
        .execute_contract(
            env.admin.clone(),
            env.daodao.clone(),
            &MockDaoExecuteMsg::SetMandate {
                proposal_id: "prop-no-mandate".to_string(),
                model_hash_after: HASH_V1.to_string(),
                active: true,
                revoked: false,
                expires_at: BASE_TIME + 3_600,
            },
            &[],
        )
        .unwrap();
    let (d_only_daodao, has_event) = submit_proposal(&mut env, p1.clone());
    assert!(!d_only_daodao.approved);
    assert_eq!(d_only_daodao.status, STATUS_REJECTED_NO_MANDATE);
    assert!(!has_event);

    // 2c. Agents DAO com mandato revogado -> REJECTED_NO_MANDATE.
    env.app
        .execute_contract(
            env.admin.clone(),
            env.agents_dao.clone(),
            &MockDaoExecuteMsg::SetMandate {
                proposal_id: "prop-no-mandate".to_string(),
                model_hash_after: HASH_V1.to_string(),
                active: true,
                revoked: true,
                expires_at: BASE_TIME + 3_600,
            },
            &[],
        )
        .unwrap();
    let (d_revoked, has_event) = submit_proposal(&mut env, p1.clone());
    assert!(!d_revoked.approved);
    assert_eq!(d_revoked.status, STATUS_REJECTED_NO_MANDATE);
    assert!(!has_event);

    // 2d. Agents DAO com mandato expirado (expires_at <= block.time) -> REJECTED_NO_MANDATE.
    env.app
        .execute_contract(
            env.admin.clone(),
            env.agents_dao.clone(),
            &MockDaoExecuteMsg::SetMandate {
                proposal_id: "prop-no-mandate".to_string(),
                model_hash_after: HASH_V1.to_string(),
                active: true,
                revoked: false,
                expires_at: BASE_TIME,
            },
            &[],
        )
        .unwrap();
    let (d_expired, has_event) = submit_proposal(&mut env, p1);
    assert!(!d_expired.approved);
    assert_eq!(d_expired.status, STATUS_REJECTED_NO_MANDATE);
    assert!(!has_event);

    // Nenhuma mensagem cross-chain foi emitida ou persistida.
    let state: StateResponse = env
        .app
        .wrap()
        .query_wasm_smart(env.gate.clone(), &QueryMsg::GetState {})
        .unwrap();
    assert_eq!(state.last_bridge_nonce, 0);
    assert_eq!(state.active_model_hash, INITIAL_MODEL_HASH);
}

// ============================================================================
// 3. Falsificador de paridade MG-1..MG-7 + consultas nativas `uni-7`
// ============================================================================

#[test]
fn mg1_to_mg7_parity_and_cross_chain_promotion_payload() {
    let mut env = setup_uni7();

    // 3a. MG-1: métrica falsificada (|recomputed - declared| > delta_tolerance=1)
    grant_dual_mandate_and_escrow(&mut env, "prop-mg1", HASH_V1);
    let mut p_mg1 = valid_proposal(
        "prop-mg1",
        "model-mg1",
        "1.0.0",
        MODEL_V1_EVM,
        INITIAL_MODEL_HASH,
        HASH_V1,
        1_000_000,
        200_000,
        10_000,
    );
    p_mg1.recomputed_delta_norm = 1_000_002;
    let (d_mg1, has_event) = submit_proposal(&mut env, p_mg1);
    assert!(!d_mg1.approved);
    assert_eq!(d_mg1.status, STATUS_REJECTED_FALSIFIED_METRICS);
    assert!(!has_event);

    // 3b. MG-2: endereço EVM nulo -> REJECTED_INVALID_METRICS
    grant_dual_mandate_and_escrow(&mut env, "prop-mg2", HASH_V1);
    let p_mg2 = valid_proposal(
        "prop-mg2",
        "model-mg2",
        "1.0.0",
        "0x0000000000000000000000000000000000000000",
        INITIAL_MODEL_HASH,
        HASH_V1,
        1_000_000,
        200_000,
        10_000,
    );
    let (d_mg2, _) = submit_proposal(&mut env, p_mg2);
    assert!(!d_mg2.approved);
    assert_eq!(d_mg2.status, STATUS_REJECTED_INVALID_METRICS);

    // 3c. MG-3: deltaNorm > 5e6, budgetRatio > 0.8e6, forgetting > 0.15e6
    grant_dual_mandate_and_escrow(&mut env, "prop-mg3-delta", HASH_V1);
    let (d_delta, _) = submit_proposal(
        &mut env,
        valid_proposal(
            "prop-mg3-delta",
            "model-delta",
            "1.0.0",
            MODEL_V1_EVM,
            INITIAL_MODEL_HASH,
            HASH_V1,
            5_000_001,
            200_000,
            10_000,
        ),
    );
    assert_eq!(d_delta.status, STATUS_REJECTED_DELTA_NORM_VIOLATION);

    grant_dual_mandate_and_escrow(&mut env, "prop-mg3-budget", HASH_V1);
    let (d_budget, _) = submit_proposal(
        &mut env,
        valid_proposal(
            "prop-mg3-budget",
            "model-budget",
            "1.0.0",
            MODEL_V1_EVM,
            INITIAL_MODEL_HASH,
            HASH_V1,
            1_000_000,
            800_001,
            10_000,
        ),
    );
    assert_eq!(d_budget.status, STATUS_REJECTED_BUDGET_EXHAUSTED);

    grant_dual_mandate_and_escrow(&mut env, "prop-mg3-forget", HASH_V1);
    let (d_forget, _) = submit_proposal(
        &mut env,
        valid_proposal(
            "prop-mg3-forget",
            "model-forget",
            "1.0.0",
            MODEL_V1_EVM,
            INITIAL_MODEL_HASH,
            HASH_V1,
            1_000_000,
            200_000,
            150_001,
        ),
    );
    assert_eq!(
        d_forget.status,
        STATUS_REJECTED_CATASTROPHIC_FORGETTING_RISK
    );

    // 3d. MG-4: predecessor obsoleto -> REJECTED_STALE_PREDECESSOR
    grant_dual_mandate_and_escrow(&mut env, "prop-mg4", HASH_V2);
    let (d_stale, _) = submit_proposal(
        &mut env,
        valid_proposal(
            "prop-mg4",
            "model-stale",
            "1.0.0",
            MODEL_V1_EVM,
            HASH_V1, // ativo ainda é INITIAL_MODEL_HASH
            HASH_V2,
            1_000_000,
            200_000,
            10_000,
        ),
    );
    assert_eq!(d_stale.status, STATUS_REJECTED_STALE_PREDECESSOR);

    // 3e. MG-6: escopo proibido (`metacognitive.gate`) -> REJECTED_AUTHORITY_VIOLATION
    grant_dual_mandate_and_escrow(&mut env, "prop-mg6", HASH_V1);
    let mut p_mg6 = valid_proposal(
        "prop-mg6",
        "model-mg6",
        "1.0.0",
        MODEL_V1_EVM,
        INITIAL_MODEL_HASH,
        HASH_V1,
        1_000_000,
        200_000,
        10_000,
    );
    p_mg6.target_scope = "metacognitive.policy".to_string();
    let (d_mg6, _) = submit_proposal(&mut env, p_mg6);
    assert_eq!(d_mg6.status, STATUS_REJECTED_AUTHORITY_VIOLATION);

    // 3f. Aprovação v1 + emissão de payload cross-chain canônico (MG-7)
    grant_dual_mandate_and_escrow(&mut env, "prop-v1", HASH_V1);
    let p_v1 = valid_proposal(
        "prop-v1",
        "model-v1",
        "1.0.0",
        MODEL_V1_EVM,
        INITIAL_MODEL_HASH,
        HASH_V1,
        5_000_000,
        300_000,
        50_000,
    );
    let (d_v1, has_event_v1) = submit_proposal(&mut env, p_v1.clone());
    assert!(d_v1.approved);
    assert_eq!(d_v1.status, STATUS_AUTHORIZED_FOR_INTEGRATION);
    assert_eq!(d_v1.bridge_nonce, Some(1));
    assert!(has_event_v1);

    let payload_resp: CrossChainPayloadResponse = env
        .app
        .wrap()
        .query_wasm_smart(
            env.gate.clone(),
            &QueryMsg::GetCrossChainPayload { bridge_nonce: 1 },
        )
        .unwrap();
    let payload = payload_resp.payload.expect("payload cross-chain ausente");
    assert_eq!(payload.source_chain_id, PILOT_CHAIN_ID);
    assert_eq!(payload.target_evm_chain_id, 421614);
    assert_eq!(payload.target_evm_bridge_receiver, BRIDGE_RECEIVER_EVM);
    assert_eq!(payload.proposal_id, "prop-v1");
    assert_eq!(payload.model_version, "1.0.0");
    assert!(payload.daodao_mandate_active && payload.agents_dao_mandate_active);

    // 3g. MG-5: replay de proposal_id -> REJECTED_APPROVAL_REPLAY
    let (d_replay, has_event_replay) = submit_proposal(&mut env, p_v1);
    assert!(!d_replay.approved);
    assert_eq!(d_replay.status, STATUS_REJECTED_APPROVAL_REPLAY);
    assert!(!has_event_replay);

    // 3h. Aprovação v2 (cumulative = 5e6 + 5e6 = 10e6) e rejeição cumulativa em v3 (> 10e6)
    grant_dual_mandate_and_escrow(&mut env, "prop-v2", HASH_V2);
    let (d_v2, has_event_v2) = submit_proposal(
        &mut env,
        valid_proposal(
            "prop-v2",
            "model-v2",
            "2.0.0",
            MODEL_V2_EVM,
            HASH_V1,
            HASH_V2,
            5_000_000,
            400_000,
            80_000,
        ),
    );
    assert!(d_v2.approved);
    assert_eq!(d_v2.bridge_nonce, Some(2));
    assert!(has_event_v2);

    grant_dual_mandate_and_escrow(&mut env, "prop-v3", HASH_V3);
    let (d_v3, has_event_v3) = submit_proposal(
        &mut env,
        valid_proposal(
            "prop-v3",
            "model-v3",
            "3.0.0",
            MODEL_V3_EVM,
            HASH_V2,
            HASH_V3,
            1, // 10_000_000 + 1 > 10_000_000
            100_000,
            10_000,
        ),
    );
    assert!(!d_v3.approved);
    assert_eq!(d_v3.status, STATUS_REJECTED_CUMULATIVE_BUDGET_EXCEEDED);
    assert!(!has_event_v3);

    // Consulta de telemetria nativa do `agent-registry` (`codeId 69`) + `task-ledger`/`escrow`.
    let ctx: AgentGovernanceContextResponse = env
        .app
        .wrap()
        .query_wasm_smart(
            env.gate.clone(),
            &QueryMsg::QueryAgentGovernanceContext {
                agent_id: AGENT_ID.to_string(),
                proposal_id: "prop-v2".to_string(),
            },
        )
        .unwrap();
    assert_eq!(ctx.agent.trust_score, 900_000);
    assert_eq!(ctx.escrow.escrow_amount, 5_000);

    // Ledger append-only registrou todas as 11 avaliações.
    let ledger_len: LedgerLengthResponse = env
        .app
        .wrap()
        .query_wasm_smart(env.gate.clone(), &QueryMsg::GetLedgerLength {})
        .unwrap();
    assert_eq!(ledger_len.length, 11);
}

#[test]
fn native_agent_registry_and_escrow_checks_fail_closed() {
    let mut env = setup_uni7();
    grant_dual_mandate_and_escrow(&mut env, "prop-escrow-disputed", HASH_V1);

    // Escrow em disputa deve bloquear promoção sem emitir evento bridge.
    env.app
        .execute_contract(
            env.admin.clone(),
            env.escrow.clone(),
            &MockEscrowExecuteMsg::SetEscrow {
                agent_id: AGENT_ID.to_string(),
                proposal_id: "prop-escrow-disputed".to_string(),
                escrow_amount: 5_000,
                disputed: true,
                slashed: false,
                active: true,
            },
            &[],
        )
        .unwrap();

    let (d_escrow, has_event) = submit_proposal(
        &mut env,
        valid_proposal(
            "prop-escrow-disputed",
            "model-v1",
            "1.0.0",
            MODEL_V1_EVM,
            INITIAL_MODEL_HASH,
            HASH_V1,
            1_000_000,
            200_000,
            10_000,
        ),
    );
    assert!(!d_escrow.approved);
    assert_eq!(d_escrow.status, STATUS_REJECTED_BUDGET_EXHAUSTED);
    assert!(!has_event);

    // Agente revogado no `agent-registry` (`codeId 69`) deve ser rejeitado.
    env.app
        .execute_contract(
            env.admin.clone(),
            env.agent_registry.clone(),
            &MockAgentRegistryExecuteMsg::SetAgent {
                agent_id: AGENT_ID.to_string(),
                active: false,
                revoked: true,
                trust_score: 900_000,
                last_updated_at: BASE_TIME,
            },
            &[],
        )
        .unwrap();

    let (d_agent, has_event) = submit_proposal(
        &mut env,
        valid_proposal(
            "prop-escrow-disputed",
            "model-v1",
            "1.0.0",
            MODEL_V1_EVM,
            INITIAL_MODEL_HASH,
            HASH_V1,
            1_000_000,
            200_000,
            10_000,
        ),
    );
    assert!(!d_agent.approved);
    assert_eq!(d_agent.status, STATUS_REJECTED_UNAUTHORIZED_SIGNER);
    assert!(!has_event);
}
