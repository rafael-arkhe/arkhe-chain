#[cfg(not(feature = "library"))]
use cosmwasm_std::entry_point;
use cosmwasm_std::{to_json_binary, Binary, Deps, DepsMut, Env, MessageInfo, Response, StdResult};
use cw2::set_contract_version;

use crate::error::ContractError;
use crate::msg::{
    HeartbeatStateResponse, InstantiateMsg, JailRecoveryCapabilityResponse, QueryMsg, SudoMsg,
};
use crate::state::{Config, HeartbeatState, CONFIG, HEARTBEAT_STATE};

pub const CONTRACT_NAME: &str = "crates.io:xclock-heartbeat-supervisor";
pub const CONTRACT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Teto de gás por contrato imposto pelo EndBlocker Juno `x/clock` v2.
pub const JUNO_XCLOCK_V2_MAX_GAS: u64 = 100_000;

/// Tamanho máximo aceito para o hash de bloco recebido em `ClockEndBlock` (gravação estritamente O(1)).
pub const MAX_BLOCK_HASH_LEN: usize = 128;

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn instantiate(
    deps: DepsMut,
    _env: Env,
    info: MessageInfo,
    msg: InstantiateMsg,
) -> Result<Response, ContractError> {
    set_contract_version(deps.storage, CONTRACT_NAME, CONTRACT_VERSION)?;

    let admin = match msg.admin {
        Some(addr) => deps.api.addr_validate(&addr)?,
        None => info.sender,
    };

    let max_endblocker_gas = msg.max_endblocker_gas.unwrap_or(JUNO_XCLOCK_V2_MAX_GAS);
    if max_endblocker_gas == 0 || max_endblocker_gas > JUNO_XCLOCK_V2_MAX_GAS {
        return Err(ContractError::InvalidEndBlockerGasCap {
            provided: max_endblocker_gas,
            cap: JUNO_XCLOCK_V2_MAX_GAS,
        });
    }

    CONFIG.save(
        deps.storage,
        &Config {
            admin: admin.clone(),
            max_endblocker_gas,
        },
    )?;
    HEARTBEAT_STATE.save(deps.storage, &HeartbeatState::default())?;

    Ok(Response::new()
        .add_attribute("action", "instantiate")
        .add_attribute("admin", admin)
        .add_attribute("max_endblocker_gas", max_endblocker_gas.to_string()))
}

/// Ponto de entrada `sudo` invocado exclusivamente pelo módulo Juno `x/clock` v2.
#[cfg_attr(not(feature = "library"), entry_point)]
pub fn sudo(deps: DepsMut, env: Env, msg: SudoMsg) -> Result<Response, ContractError> {
    match msg {
        SudoMsg::ClockEndBlock { hash } => sudo_clock_end_block(deps, env, hash),
        SudoMsg::Unjail {} => sudo_unjail(deps, env),
    }
}

/// Executa uma única leitura + gravação `O(1)` de heartbeat sem loops, vetores dinâmicos ou submensagens.
fn sudo_clock_end_block(deps: DepsMut, env: Env, hash: String) -> Result<Response, ContractError> {
    if hash.is_empty() || hash.len() > MAX_BLOCK_HASH_LEN {
        return Err(ContractError::InvalidBlockHash {
            max_len: MAX_BLOCK_HASH_LEN,
        });
    }

    let mut state = HEARTBEAT_STATE.load(deps.storage)?;
    if state.tick_count > 0 && env.block.height < state.last_block_height {
        return Err(ContractError::NonMonotonicBlockHeight {
            provided: env.block.height,
            last: state.last_block_height,
        });
    }

    state.tick_count = state.tick_count.saturating_add(1);
    state.last_block_height = env.block.height;
    state.last_block_time = env.block.time.seconds();
    state.last_hash = hash;

    HEARTBEAT_STATE.save(deps.storage, &state)?;

    Ok(Response::new()
        .add_attribute("action", "clock_end_block")
        .add_attribute("tick_count", state.tick_count.to_string())
        .add_attribute("block_height", state.last_block_height.to_string()))
}

/// Recupera o contrato de prisão permanente no `x/clock` v2 via `junod tx clock unjail`.
fn sudo_unjail(deps: DepsMut, env: Env) -> Result<Response, ContractError> {
    let mut state = HEARTBEAT_STATE.load(deps.storage)?;
    state.unjail_count = state.unjail_count.saturating_add(1);
    state.last_unjail_height = env.block.height;
    state.last_unjail_time = env.block.time.seconds();

    HEARTBEAT_STATE.save(deps.storage, &state)?;

    Ok(Response::new()
        .add_attribute("action", "unjail")
        .add_attribute("unjail_count", state.unjail_count.to_string())
        .add_attribute("unjail_height", state.last_unjail_height.to_string()))
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn query(deps: Deps, _env: Env, msg: QueryMsg) -> StdResult<Binary> {
    match msg {
        QueryMsg::HeartbeatState {} => to_json_binary(&query_heartbeat_state(deps)?),
        QueryMsg::JailRecoveryCapability {} => {
            to_json_binary(&query_jail_recovery_capability(deps)?)
        }
    }
}

fn query_heartbeat_state(deps: Deps) -> StdResult<HeartbeatStateResponse> {
    let state = HEARTBEAT_STATE.load(deps.storage)?;
    Ok(HeartbeatStateResponse {
        tick_count: state.tick_count,
        last_block_height: state.last_block_height,
        last_block_time: state.last_block_time,
        last_hash: state.last_hash,
        unjail_count: state.unjail_count,
        last_unjail_height: state.last_unjail_height,
        last_unjail_time: state.last_unjail_time,
        partition_guard: state.partition_guard,
    })
}

fn query_jail_recovery_capability(deps: Deps) -> StdResult<JailRecoveryCapabilityResponse> {
    let config = CONFIG.load(deps.storage)?;
    let state = HEARTBEAT_STATE.load(deps.storage)?;
    Ok(JailRecoveryCapabilityResponse {
        sudo_unjail_supported: true,
        contract_name: CONTRACT_NAME.to_string(),
        contract_version: CONTRACT_VERSION.to_string(),
        admin: config.admin,
        max_endblocker_gas: config.max_endblocker_gas,
        unjail_count: state.unjail_count,
        last_unjail_height: state.last_unjail_height,
        last_unjail_time: state.last_unjail_time,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use cosmwasm_std::testing::{message_info, mock_dependencies, mock_env};
    use cosmwasm_std::{from_json, Timestamp};
    use cw_multi_test::{App, ContractWrapper, Executor};

    #[test]
    fn instantiate_initializes_zeroed_heartbeat_and_capability() {
        let mut deps = mock_dependencies();
        let env = mock_env();
        let admin = deps.api.addr_make("admin");
        let info = message_info(&admin, &[]);

        let res = instantiate(
            deps.as_mut(),
            env.clone(),
            info,
            InstantiateMsg {
                admin: None,
                max_endblocker_gas: None,
                ..InstantiateMsg::default()
            },
        )
        .unwrap();
        assert!(res.messages.is_empty());

        let state: HeartbeatStateResponse =
            from_json(query(deps.as_ref(), env.clone(), QueryMsg::HeartbeatState {}).unwrap())
                .unwrap();
        assert_eq!(state.tick_count, 0);
        assert_eq!(state.last_block_height, 0);
        assert_eq!(state.last_block_time, 0);
        assert_eq!(state.last_hash, "");
        assert_eq!(state.unjail_count, 0);

        let cap: JailRecoveryCapabilityResponse =
            from_json(query(deps.as_ref(), env, QueryMsg::JailRecoveryCapability {}).unwrap())
                .unwrap();
        assert!(cap.sudo_unjail_supported);
        assert_eq!(cap.max_endblocker_gas, JUNO_XCLOCK_V2_MAX_GAS);
        assert_eq!(cap.admin, admin);
    }

    #[test]
    fn instantiate_rejects_gas_cap_above_juno_limit() {
        let mut deps = mock_dependencies();
        let env = mock_env();
        let admin = deps.api.addr_make("admin");
        let info = message_info(&admin, &[]);

        let err = instantiate(
            deps.as_mut(),
            env,
            info,
            InstantiateMsg {
                admin: None,
                max_endblocker_gas: Some(100_001),
                ..InstantiateMsg::default()
            },
        )
        .unwrap_err();
        assert_eq!(
            err,
            ContractError::InvalidEndBlockerGasCap {
                provided: 100_001,
                cap: JUNO_XCLOCK_V2_MAX_GAS,
            }
        );
    }

    #[test]
    fn sudo_clock_end_block_updates_state_monotonically_with_zero_submessages() {
        let mut deps = mock_dependencies();
        let mut env = mock_env();
        let admin = deps.api.addr_make("admin");
        instantiate(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: None,
                max_endblocker_gas: None,
                ..InstantiateMsg::default()
            },
        )
        .unwrap();

        env.block.height = 100;
        env.block.time = Timestamp::from_seconds(1_700_000_100);
        let hash1 = "a".repeat(64);
        let res1 = sudo(
            deps.as_mut(),
            env.clone(),
            SudoMsg::ClockEndBlock {
                hash: hash1.clone(),
            },
        )
        .unwrap();
        assert!(res1.messages.is_empty());

        env.block.height = 101;
        env.block.time = Timestamp::from_seconds(1_700_000_106);
        let hash2 = "b".repeat(64);
        let res2 = sudo(
            deps.as_mut(),
            env.clone(),
            SudoMsg::ClockEndBlock {
                hash: hash2.clone(),
            },
        )
        .unwrap();
        assert!(res2.messages.is_empty());

        let state: HeartbeatStateResponse =
            from_json(query(deps.as_ref(), env.clone(), QueryMsg::HeartbeatState {}).unwrap())
                .unwrap();
        assert_eq!(state.tick_count, 2);
        assert_eq!(state.last_block_height, 101);
        assert_eq!(state.last_block_time, 1_700_000_106);
        assert_eq!(state.last_hash, hash2);

        // Regressão de altura deve falhar fechado.
        env.block.height = 100;
        let err = sudo(deps.as_mut(), env, SudoMsg::ClockEndBlock { hash: hash1 }).unwrap_err();
        assert_eq!(
            err,
            ContractError::NonMonotonicBlockHeight {
                provided: 100,
                last: 101,
            }
        );
    }

    #[test]
    fn sudo_clock_end_block_rejects_empty_or_oversized_hash() {
        let mut deps = mock_dependencies();
        let env = mock_env();
        let admin = deps.api.addr_make("admin");
        instantiate(
            deps.as_mut(),
            env.clone(),
            message_info(&admin, &[]),
            InstantiateMsg {
                admin: None,
                max_endblocker_gas: None,
                ..InstantiateMsg::default()
            },
        )
        .unwrap();

        let err_empty = sudo(
            deps.as_mut(),
            env.clone(),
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

        let err_long = sudo(
            deps.as_mut(),
            env,
            SudoMsg::ClockEndBlock {
                hash: "f".repeat(MAX_BLOCK_HASH_LEN + 1),
            },
        )
        .unwrap_err();
        assert_eq!(
            err_long,
            ContractError::InvalidBlockHash {
                max_len: MAX_BLOCK_HASH_LEN
            }
        );
    }

    #[test]
    fn sudo_unjail_recovers_with_zero_errors_and_resumes_ticks_in_multitest() {
        let mut app = App::default();
        let code = ContractWrapper::new(
            |_deps, _env, _info, _msg: cosmwasm_std::Empty| -> Result<Response, ContractError> {
                Ok(Response::new())
            },
            instantiate,
            query,
        )
        .with_sudo(sudo);
        let code_id = app.store_code(Box::new(code));

        let admin = app.api().addr_make("admin");
        let contract_addr = app
            .instantiate_contract(
                code_id,
                admin.clone(),
                &InstantiateMsg {
                    admin: Some(admin.to_string()),
                    max_endblocker_gas: Some(JUNO_XCLOCK_V2_MAX_GAS),
                    ..InstantiateMsg::default()
                },
                &[],
                "xclock-heartbeat-supervisor",
                None,
            )
            .unwrap();

        // Pré-registro: verifica capacidade Sudo(unjail) antes de qualquer tick.
        let cap: JailRecoveryCapabilityResponse = app
            .wrap()
            .query_wasm_smart(contract_addr.clone(), &QueryMsg::JailRecoveryCapability {})
            .unwrap();
        assert!(cap.sudo_unjail_supported);

        // Executa Sudo(unjail) simulando recuperação de prisão permanente do x/clock v2.
        app.wasm_sudo(contract_addr.clone(), &SudoMsg::Unjail {})
            .unwrap();

        // Retoma ticks EndBlocker após unjail.
        app.wasm_sudo(
            contract_addr.clone(),
            &SudoMsg::ClockEndBlock {
                hash: "deadbeef".repeat(8),
            },
        )
        .unwrap();

        let state: HeartbeatStateResponse = app
            .wrap()
            .query_wasm_smart(contract_addr, &QueryMsg::HeartbeatState {})
            .unwrap();
        assert_eq!(state.unjail_count, 1);
        assert_eq!(state.tick_count, 1);
        assert_eq!(state.last_hash, "deadbeef".repeat(8));
    }
}
