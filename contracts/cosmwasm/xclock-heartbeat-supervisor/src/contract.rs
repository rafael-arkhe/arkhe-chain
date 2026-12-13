#[cfg(not(feature = "library"))]
use cosmwasm_std::entry_point;
use cosmwasm_std::{to_json_binary, Binary, Deps, DepsMut, Env, MessageInfo, Response, StdResult};
use cw2::set_contract_version;

use crate::error::ContractError;
use crate::msg::{
    CapabilitiesResponse, ConfigResponse, HeartbeatResponse, InstantiateMsg, QueryMsg, SudoMsg,
};
use crate::state::{
    Config, HeartbeatState, UnjailState, CONFIG, HEARTBEAT_STATE, JUNO_XCLOCK_MAX_GAS,
    MAX_BLOCK_HASH_LEN, UNJAIL_STATE,
};

const CONTRACT_NAME: &str = "crates.io:xclock-heartbeat-supervisor";
const CONTRACT_VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn instantiate(
    deps: DepsMut,
    _env: Env,
    info: MessageInfo,
    msg: InstantiateMsg,
) -> Result<Response, ContractError> {
    if !info.funds.is_empty() {
        return Err(ContractError::UnexpectedFunds);
    }

    let admin = deps.api.addr_validate(&msg.admin)?;
    let max_gas_budget = msg.max_gas_budget.unwrap_or(JUNO_XCLOCK_MAX_GAS);
    if max_gas_budget == 0 || max_gas_budget > JUNO_XCLOCK_MAX_GAS {
        return Err(ContractError::InvalidGasBudget {
            max: JUNO_XCLOCK_MAX_GAS,
        });
    }

    set_contract_version(deps.storage, CONTRACT_NAME, CONTRACT_VERSION)?;
    CONFIG.save(
        deps.storage,
        &Config {
            admin: admin.clone(),
            max_gas_budget,
        },
    )?;
    HEARTBEAT_STATE.save(deps.storage, &HeartbeatState::default())?;
    UNJAIL_STATE.save(deps.storage, &UnjailState::default())?;

    Ok(Response::new()
        .add_attribute("action", "instantiate")
        .add_attribute("admin", admin)
        .add_attribute("max_gas_budget", max_gas_budget.to_string()))
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn sudo(deps: DepsMut, env: Env, msg: SudoMsg) -> Result<Response, ContractError> {
    match msg {
        SudoMsg::ClockEndBlock { hash } => sudo_clock_end_block(deps, env, hash),
        SudoMsg::Unjail {} => sudo_unjail(deps, env),
    }
}

/// Handler `SudoMsg::ClockEndBlock { hash }` do EndBlocker Juno `x/clock` v2.
///
/// Executa exatamente uma leitura e uma escrita `O(1)` no item `HEARTBEAT_STATE`,
/// sem loops, sem coleções dinâmicas e sem submensagens.
fn sudo_clock_end_block(deps: DepsMut, env: Env, hash: String) -> Result<Response, ContractError> {
    if hash.is_empty() || hash.len() > MAX_BLOCK_HASH_LEN {
        return Err(ContractError::InvalidBlockHash {
            max_len: MAX_BLOCK_HASH_LEN,
        });
    }

    let prev = HEARTBEAT_STATE.may_load(deps.storage)?.unwrap_or_default();
    let next_tick = prev
        .tick_count
        .checked_add(1)
        .ok_or(ContractError::CounterOverflow)?;

    let next_state = HeartbeatState {
        tick_count: next_tick,
        last_block_height: env.block.height,
        last_block_time: env.block.time.seconds(),
        last_hash: hash,
    };
    HEARTBEAT_STATE.save(deps.storage, &next_state)?;

    Ok(Response::new()
        .add_attribute("action", "clock_end_block")
        .add_attribute("tick_count", next_tick.to_string()))
}

/// Handler `SudoMsg::Unjail {}` exigido antes de `junod tx clock register-contract`
/// para garantir recuperação determinística via `junod tx clock unjail`.
fn sudo_unjail(deps: DepsMut, env: Env) -> Result<Response, ContractError> {
    let prev = UNJAIL_STATE.may_load(deps.storage)?.unwrap_or_default();
    let next_count = prev
        .unjail_count
        .checked_add(1)
        .ok_or(ContractError::CounterOverflow)?;

    let next_unjail = UnjailState {
        unjail_count: next_count,
        last_unjail_height: env.block.height,
        last_unjail_time: env.block.time.seconds(),
    };
    UNJAIL_STATE.save(deps.storage, &next_unjail)?;

    Ok(Response::new()
        .add_attribute("action", "unjail")
        .add_attribute("unjail_count", next_count.to_string()))
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn query(deps: Deps, _env: Env, msg: QueryMsg) -> StdResult<Binary> {
    match msg {
        QueryMsg::GetHeartbeat {} => to_json_binary(&query_heartbeat(deps)?),
        QueryMsg::GetCapabilities {} => to_json_binary(&query_capabilities(deps)?),
        QueryMsg::GetConfig {} => to_json_binary(&query_config(deps)?),
    }
}

fn query_heartbeat(deps: Deps) -> StdResult<HeartbeatResponse> {
    let state = HEARTBEAT_STATE.load(deps.storage)?;
    Ok(HeartbeatResponse {
        tick_count: state.tick_count,
        last_block_height: state.last_block_height,
        last_block_time: state.last_block_time,
        last_hash: state.last_hash,
    })
}

fn query_capabilities(deps: Deps) -> StdResult<CapabilitiesResponse> {
    let cfg = CONFIG.load(deps.storage)?;
    let unjail = UNJAIL_STATE.load(deps.storage)?;
    Ok(CapabilitiesResponse {
        contract_name: CONTRACT_NAME.to_string(),
        contract_version: CONTRACT_VERSION.to_string(),
        supports_clock_end_block: true,
        supports_unjail: true,
        max_gas_budget: cfg.max_gas_budget,
        unjail_count: unjail.unjail_count,
        last_unjail_height: unjail.last_unjail_height,
        last_unjail_time: unjail.last_unjail_time,
    })
}

fn query_config(deps: Deps) -> StdResult<ConfigResponse> {
    let cfg = CONFIG.load(deps.storage)?;
    Ok(ConfigResponse {
        admin: cfg.admin,
        max_gas_budget: cfg.max_gas_budget,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use cosmwasm_std::testing::{message_info, mock_dependencies, mock_env, MockApi};
    use cosmwasm_std::{coin, from_json, Empty, Timestamp};
    use cw_multi_test::{App, ContractWrapper, Executor};

    fn instantiate_default(deps: DepsMut) {
        let admin = MockApi::default().addr_make("admin");
        let info = message_info(&admin, &[]);
        instantiate(
            deps,
            mock_env(),
            info,
            InstantiateMsg {
                admin: admin.to_string(),
                max_gas_budget: None,
            },
        )
        .expect("instanciação válida deve ter sucesso");
    }

    #[test]
    fn instantiate_rejects_funds_and_invalid_gas_budget() {
        let mut deps = mock_dependencies();
        let admin = deps.api.addr_make("admin");

        let err_funds = instantiate(
            deps.as_mut(),
            mock_env(),
            message_info(&admin, &[coin(100, "ujuno")]),
            InstantiateMsg {
                admin: admin.to_string(),
                max_gas_budget: None,
            },
        )
        .unwrap_err();
        assert_eq!(err_funds, ContractError::UnexpectedFunds);

        let err_zero = instantiate(
            deps.as_mut(),
            mock_env(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: admin.to_string(),
                max_gas_budget: Some(0),
            },
        )
        .unwrap_err();
        assert_eq!(
            err_zero,
            ContractError::InvalidGasBudget {
                max: JUNO_XCLOCK_MAX_GAS
            }
        );

        let err_over = instantiate(
            deps.as_mut(),
            mock_env(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: admin.to_string(),
                max_gas_budget: Some(JUNO_XCLOCK_MAX_GAS + 1),
            },
        )
        .unwrap_err();
        assert_eq!(
            err_over,
            ContractError::InvalidGasBudget {
                max: JUNO_XCLOCK_MAX_GAS
            }
        );
    }

    #[test]
    fn clock_end_block_updates_monotonic_state_in_o1() {
        let mut deps = mock_dependencies();
        instantiate_default(deps.as_mut());

        let mut env1 = mock_env();
        env1.block.height = 10_001;
        env1.block.time = Timestamp::from_seconds(1_700_000_010);

        let res1 = sudo(
            deps.as_mut(),
            env1.clone(),
            SudoMsg::ClockEndBlock {
                hash: "aa11bb22cc33dd44".to_string(),
            },
        )
        .expect("primeiro tick ClockEndBlock deve ter sucesso");
        assert!(res1.messages.is_empty(), "zero submensagens permitidas");

        let hb1: HeartbeatResponse =
            from_json(query(deps.as_ref(), env1, QueryMsg::GetHeartbeat {}).unwrap()).unwrap();
        assert_eq!(hb1.tick_count, 1);
        assert_eq!(hb1.last_block_height, 10_001);
        assert_eq!(hb1.last_block_time, 1_700_000_010);
        assert_eq!(hb1.last_hash, "aa11bb22cc33dd44");

        let mut env2 = mock_env();
        env2.block.height = 10_002;
        env2.block.time = Timestamp::from_seconds(1_700_000_016);
        sudo(
            deps.as_mut(),
            env2.clone(),
            SudoMsg::ClockEndBlock {
                hash: "ee55ff6677889900".to_string(),
            },
        )
        .expect("segundo tick ClockEndBlock deve ter sucesso");

        let hb2: HeartbeatResponse =
            from_json(query(deps.as_ref(), env2, QueryMsg::GetHeartbeat {}).unwrap()).unwrap();
        assert_eq!(hb2.tick_count, 2);
        assert_eq!(hb2.last_block_height, 10_002);
        assert_eq!(hb2.last_block_time, 1_700_000_016);
        assert_eq!(hb2.last_hash, "ee55ff6677889900");
    }

    #[test]
    fn clock_end_block_rejects_empty_or_oversized_hash() {
        let mut deps = mock_dependencies();
        instantiate_default(deps.as_mut());

        let err_empty = sudo(
            deps.as_mut(),
            mock_env(),
            SudoMsg::ClockEndBlock {
                hash: String::new(),
            },
        )
        .unwrap_err();
        assert_eq!(
            err_empty,
            ContractError::InvalidBlockHash {
                max_len: MAX_BLOCK_HASH_LEN
            }
        );

        let err_large = sudo(
            deps.as_mut(),
            mock_env(),
            SudoMsg::ClockEndBlock {
                hash: "a".repeat(MAX_BLOCK_HASH_LEN + 1),
            },
        )
        .unwrap_err();
        assert_eq!(
            err_large,
            ContractError::InvalidBlockHash {
                max_len: MAX_BLOCK_HASH_LEN
            }
        );
    }

    #[test]
    fn sudo_unjail_pre_registration_recovery_and_capabilities() {
        let mut deps = mock_dependencies();
        instantiate_default(deps.as_mut());

        let caps_before: CapabilitiesResponse =
            from_json(query(deps.as_ref(), mock_env(), QueryMsg::GetCapabilities {}).unwrap())
                .unwrap();
        assert!(caps_before.supports_clock_end_block);
        assert!(caps_before.supports_unjail);
        assert_eq!(caps_before.max_gas_budget, JUNO_XCLOCK_MAX_GAS);
        assert_eq!(caps_before.unjail_count, 0);

        let mut env_unjail = mock_env();
        env_unjail.block.height = 42_000;
        env_unjail.block.time = Timestamp::from_seconds(1_700_050_000);
        let res = sudo(deps.as_mut(), env_unjail.clone(), SudoMsg::Unjail {})
            .expect("SudoMsg::Unjail deve ter sucesso antes do registro no x/clock");
        assert!(res.messages.is_empty());

        let caps_after: CapabilitiesResponse =
            from_json(query(deps.as_ref(), env_unjail, QueryMsg::GetCapabilities {}).unwrap())
                .unwrap();
        assert_eq!(caps_after.unjail_count, 1);
        assert_eq!(caps_after.last_unjail_height, 42_000);
        assert_eq!(caps_after.last_unjail_time, 1_700_050_000);
    }

    #[test]
    fn multi_test_full_lifecycle_clock_unjail_and_resume() {
        let mut app = App::default();
        let admin = app.api().addr_make("juno-admin");

        let code = ContractWrapper::new(
            |_deps: DepsMut,
             _env: Env,
             _info: MessageInfo,
             _msg: Empty|
             -> Result<Response, ContractError> { Ok(Response::new()) },
            instantiate,
            query,
        )
        .with_sudo(sudo);
        let code_id = app.store_code(Box::new(code));

        let contract_addr = app
            .instantiate_contract(
                code_id,
                admin.clone(),
                &InstantiateMsg {
                    admin: admin.to_string(),
                    max_gas_budget: Some(40_000),
                },
                &[],
                "xclock-heartbeat-supervisor",
                Some(admin.to_string()),
            )
            .expect("instanciação no cw-multi-test deve ter sucesso");

        // Tick 1 via SudoMsg::ClockEndBlock
        app.wasm_sudo(
            contract_addr.clone(),
            &SudoMsg::ClockEndBlock {
                hash: "block-hash-1".to_string(),
            },
        )
        .expect("ClockEndBlock 1 deve ter sucesso");

        // Simula recuperação de jail via SudoMsg::Unjail
        app.wasm_sudo(contract_addr.clone(), &SudoMsg::Unjail {})
            .expect("Unjail deve ter sucesso");

        // Tick 2 após recuperação
        app.wasm_sudo(
            contract_addr.clone(),
            &SudoMsg::ClockEndBlock {
                hash: "block-hash-2".to_string(),
            },
        )
        .expect("ClockEndBlock 2 deve ter sucesso");

        let hb: HeartbeatResponse = app
            .wrap()
            .query_wasm_smart(&contract_addr, &QueryMsg::GetHeartbeat {})
            .unwrap();
        assert_eq!(hb.tick_count, 2);
        assert_eq!(hb.last_hash, "block-hash-2");

        let caps: CapabilitiesResponse = app
            .wrap()
            .query_wasm_smart(&contract_addr, &QueryMsg::GetCapabilities {})
            .unwrap();
        assert!(caps.supports_clock_end_block);
        assert!(caps.supports_unjail);
        assert_eq!(caps.unjail_count, 1);
        assert_eq!(caps.max_gas_budget, 40_000);
    }
}
