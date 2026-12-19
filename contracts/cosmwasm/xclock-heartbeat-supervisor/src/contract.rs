#[cfg(not(feature = "library"))]
use cosmwasm_std::entry_point;
use cosmwasm_std::{to_json_binary, Binary, Deps, DepsMut, Env, MessageInfo, Response, StdResult};
use cw2::set_contract_version;

use crate::error::ContractError;
use crate::msg::{
    HeartbeatStateResponse, InstantiateMsg, JailRecoveryCapabilityResponse, QueryMsg, SudoMsg,
};
use crate::state::{
    Config, GuardDecision, HeartbeatState, PartitionRecoveryGuard, CONFIG, DEFAULT_MAX_BLOCK_GAP,
    DEFAULT_MAX_TIME_GAP_SECS, HEARTBEAT_STATE,
};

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

    let max_block_gap = msg.max_block_gap.unwrap_or(DEFAULT_MAX_BLOCK_GAP);
    let max_time_gap_secs = msg.max_time_gap_secs.unwrap_or(DEFAULT_MAX_TIME_GAP_SECS);
    let partition_guard = PartitionRecoveryGuard::new(max_block_gap, max_time_gap_secs)?;

    CONFIG.save(
        deps.storage,
        &Config {
            admin: admin.clone(),
            max_endblocker_gas,
        },
    )?;
    HEARTBEAT_STATE.save(
        deps.storage,
        &HeartbeatState {
            partition_guard,
            ..HeartbeatState::default()
        },
    )?;

    Ok(Response::new()
        .add_attribute("action", "instantiate")
        .add_attribute("admin", admin)
        .add_attribute("max_endblocker_gas", max_endblocker_gas.to_string())
        .add_attribute("max_block_gap", max_block_gap.to_string())
        .add_attribute("max_time_gap_secs", max_time_gap_secs.to_string()))
}

/// Ponto de entrada `sudo` invocado exclusivamente pelo módulo Juno `x/clock` v2.
#[cfg_attr(not(feature = "library"), entry_point)]
pub fn sudo(deps: DepsMut, env: Env, msg: SudoMsg) -> Result<Response, ContractError> {
    match msg {
        SudoMsg::ClockEndBlock { hash } => sudo_clock_end_block(deps, env, hash),
        SudoMsg::Unjail {} => sudo_unjail(deps, env),
    }
}

/// Executa uma única leitura + gravação `O(1)` de heartbeat com guarda `PartitionRecoveryGuard`,
/// sem loops, vetores dinâmicos ou submensagens.
fn sudo_clock_end_block(deps: DepsMut, env: Env, hash: String) -> Result<Response, ContractError> {
    if hash.is_empty() || hash.len() > MAX_BLOCK_HASH_LEN {
        return Err(ContractError::InvalidBlockHash {
            max_len: MAX_BLOCK_HASH_LEN,
        });
    }

    let mut state = HEARTBEAT_STATE.load(deps.storage)?;
    let ref_height = state.last_block_height.max(state.last_unjail_height);
    let ref_time_secs = state.last_block_time.max(state.last_unjail_time);
    let current_height = env.block.height;
    let current_time_secs = env.block.time.seconds();

    match state.partition_guard.evaluate_tick(
        state.tick_count > 0,
        ref_height,
        ref_time_secs,
        current_height,
        current_time_secs,
        &hash,
    )? {
        GuardDecision::EnterHold {
            block_gap,
            time_gap_secs,
        } => {
            state.partition_guard.enter_hold();
            HEARTBEAT_STATE.save(deps.storage, &state)?;

            Ok(Response::new()
                .add_attribute("action", "clock_end_block")
                .add_attribute("status", "HOLD")
                .add_attribute("hold_active", "true")
                .add_attribute("block_gap", block_gap.to_string())
                .add_attribute("time_gap_secs", time_gap_secs.to_string()))
        }
        GuardDecision::Allow => {
            state.tick_count = state.tick_count.saturating_add(1);
            state.last_block_height = current_height;
            state.last_block_time = current_time_secs;
            state.last_hash = hash.clone();
            state.partition_guard.record_settlement(hash);

            HEARTBEAT_STATE.save(deps.storage, &state)?;

            Ok(Response::new()
                .add_attribute("action", "clock_end_block")
                .add_attribute("status", "SETTLED")
                .add_attribute("tick_count", state.tick_count.to_string())
                .add_attribute("block_height", state.last_block_height.to_string()))
        }
    }
}

/// Recupera o contrato de prisão permanente no `x/clock` v2 via `junod tx clock unjail`
/// e libera o estado `HOLD` da guarda de partição preservando `last_settled_hash`.
fn sudo_unjail(deps: DepsMut, env: Env) -> Result<Response, ContractError> {
    let mut state = HEARTBEAT_STATE.load(deps.storage)?;
    state.unjail_count = state.unjail_count.saturating_add(1);
    state.last_unjail_height = env.block.height;
    state.last_unjail_time = env.block.time.seconds();
    state.partition_guard.release_hold();

    HEARTBEAT_STATE.save(deps.storage, &state)?;

    Ok(Response::new()
        .add_attribute("action", "unjail")
        .add_attribute("unjail_count", state.unjail_count.to_string())
        .add_attribute("unjail_height", state.last_unjail_height.to_string())
        .add_attribute("hold_active", "false"))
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

    #[test]
    fn test_no_double_settlement_after_ood_asymmetric_partition() {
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
                    max_block_gap: Some(10),
                    max_time_gap_secs: Some(60),
                },
                &[],
                "xclock-heartbeat-supervisor",
                None,
            )
            .unwrap();

        let hash_1 = "11".repeat(32);
        let hash_ood_height = "aa".repeat(32);
        let hash_2 = "22".repeat(32);
        let hash_ood_time = "bb".repeat(32);
        let hash_3 = "33".repeat(32);

        // 1. Tick nominal inicial liquida hash_1.
        app.update_block(|b| {
            b.height = 12_345;
            b.time = Timestamp::from_seconds(1_700_000_000);
        });
        app.wasm_sudo(
            contract_addr.clone(),
            &SudoMsg::ClockEndBlock {
                hash: hash_1.clone(),
            },
        )
        .unwrap();

        let state: HeartbeatStateResponse = app
            .wrap()
            .query_wasm_smart(contract_addr.clone(), &QueryMsg::HeartbeatState {})
            .unwrap();
        assert_eq!(state.tick_count, 1);
        assert!(!state.partition_guard.hold_active);
        assert_eq!(state.partition_guard.last_settled_hash, hash_1);

        // 2. Partição assimétrica OOD (salto de altura > max_block_gap, tempo nominal +6s):
        // deve ativar HOLD sem avançar liquidação.
        app.update_block(|b| {
            b.height = 12_345 + 11;
            b.time = Timestamp::from_seconds(1_700_000_006);
        });
        app.wasm_sudo(
            contract_addr.clone(),
            &SudoMsg::ClockEndBlock {
                hash: hash_ood_height.clone(),
            },
        )
        .unwrap();

        let hold_state: HeartbeatStateResponse = app
            .wrap()
            .query_wasm_smart(contract_addr.clone(), &QueryMsg::HeartbeatState {})
            .unwrap();
        assert!(
            hold_state.partition_guard.hold_active,
            "salto OOD de altura deve ativar hold_active=true"
        );
        assert_eq!(hold_state.tick_count, 1);
        assert_eq!(hold_state.last_hash, hash_1);
        assert_eq!(hold_state.partition_guard.last_settled_hash, hash_1);

        // 3. Novo tick enquanto em HOLD deve falhar fechado até SudoMsg::Unjail explícito.
        app.update_block(|b| {
            b.height = 12_357;
            b.time = Timestamp::from_seconds(1_700_000_012);
        });
        let err_hold = app
            .wasm_sudo(
                contract_addr.clone(),
                &SudoMsg::ClockEndBlock {
                    hash: hash_2.clone(),
                },
            )
            .unwrap_err();
        assert_eq!(
            err_hold.downcast_ref::<ContractError>(),
            Some(&ContractError::PartitionHoldActive {
                last_settled_hash: hash_1.clone(),
            })
        );

        // 4. Recuperação explícita via SudoMsg::Unjail libera HOLD sem apagar last_settled_hash.
        app.wasm_sudo(contract_addr.clone(), &SudoMsg::Unjail {})
            .unwrap();
        let unjailed: HeartbeatStateResponse = app
            .wrap()
            .query_wasm_smart(contract_addr.clone(), &QueryMsg::HeartbeatState {})
            .unwrap();
        assert!(!unjailed.partition_guard.hold_active);
        assert_eq!(unjailed.unjail_count, 1);
        assert_eq!(unjailed.partition_guard.last_settled_hash, hash_1);

        // 5. Reenvio do mesmo hash_1 após partição/unjail deve falhar fechado (sem liquidação duplicada).
        app.update_block(|b| {
            b.height = 12_358;
            b.time = Timestamp::from_seconds(1_700_000_018);
        });
        let err_dup = app
            .wasm_sudo(
                contract_addr.clone(),
                &SudoMsg::ClockEndBlock {
                    hash: hash_1.clone(),
                },
            )
            .unwrap_err();
        assert_eq!(
            err_dup.downcast_ref::<ContractError>(),
            Some(&ContractError::DuplicateSettledHash {
                hash: hash_1.clone(),
            })
        );

        let after_dup: HeartbeatStateResponse = app
            .wrap()
            .query_wasm_smart(contract_addr.clone(), &QueryMsg::HeartbeatState {})
            .unwrap();
        assert_eq!(after_dup.tick_count, 1);

        // 6. Hash inédito hash_2 dentro da janela pós-unjail liquida normalmente.
        app.wasm_sudo(
            contract_addr.clone(),
            &SudoMsg::ClockEndBlock {
                hash: hash_2.clone(),
            },
        )
        .unwrap();
        let settled_2: HeartbeatStateResponse = app
            .wrap()
            .query_wasm_smart(contract_addr.clone(), &QueryMsg::HeartbeatState {})
            .unwrap();
        assert_eq!(settled_2.tick_count, 2);
        assert_eq!(settled_2.last_hash, hash_2);
        assert_eq!(settled_2.partition_guard.last_settled_hash, hash_2);
        assert!(!settled_2.partition_guard.hold_active);

        // 7. Partição assimétrica OOD por tempo (altura nominal +1, tempo +61s > max_time_gap_secs):
        // deve ativar HOLD sem avançar liquidação.
        app.update_block(|b| {
            b.height = 12_359;
            b.time = Timestamp::from_seconds(1_700_000_018 + 61);
        });
        app.wasm_sudo(
            contract_addr.clone(),
            &SudoMsg::ClockEndBlock {
                hash: hash_ood_time,
            },
        )
        .unwrap();
        let hold_time_state: HeartbeatStateResponse = app
            .wrap()
            .query_wasm_smart(contract_addr.clone(), &QueryMsg::HeartbeatState {})
            .unwrap();
        assert!(
            hold_time_state.partition_guard.hold_active,
            "salto OOD de tempo deve ativar hold_active=true"
        );
        assert_eq!(hold_time_state.tick_count, 2);
        assert_eq!(hold_time_state.partition_guard.last_settled_hash, hash_2);

        // 8. Unjail libera HOLD, reenvio de hash_2 falha fechado e hash_3 liquida normalmente.
        app.wasm_sudo(contract_addr.clone(), &SudoMsg::Unjail {})
            .unwrap();
        app.update_block(|b| {
            b.height = 12_360;
            b.time = Timestamp::from_seconds(1_700_000_085);
        });
        let err_dup_2 = app
            .wasm_sudo(
                contract_addr.clone(),
                &SudoMsg::ClockEndBlock {
                    hash: hash_2.clone(),
                },
            )
            .unwrap_err();
        assert_eq!(
            err_dup_2.downcast_ref::<ContractError>(),
            Some(&ContractError::DuplicateSettledHash {
                hash: hash_2.clone(),
            })
        );

        app.wasm_sudo(
            contract_addr.clone(),
            &SudoMsg::ClockEndBlock {
                hash: hash_3.clone(),
            },
        )
        .unwrap();
        let final_state: HeartbeatStateResponse = app
            .wrap()
            .query_wasm_smart(contract_addr, &QueryMsg::HeartbeatState {})
            .unwrap();
        assert_eq!(final_state.unjail_count, 2);
        assert_eq!(final_state.tick_count, 3);
        assert_eq!(final_state.last_hash, hash_3);
        assert_eq!(final_state.partition_guard.last_settled_hash, hash_3);
        assert!(!final_state.partition_guard.hold_active);
    }
}
