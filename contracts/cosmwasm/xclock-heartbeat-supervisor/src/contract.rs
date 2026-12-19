#[cfg(not(feature = "library"))]
use cosmwasm_std::entry_point;
use cosmwasm_std::{to_json_binary, Binary, Deps, DepsMut, Env, MessageInfo, Response, StdResult};
use cw2::set_contract_version;

use crate::error::ContractError;
use crate::msg::{
    ClockLivenessStatus, InstantiateMsg, JailRecoveryCapabilityResponse, LivenessEnvelopeConfig,
    LivenessEnvelopeResponse, QueryMsg, SudoMsg,
};
use crate::state::{Config, HeartbeatState, CONFIG, HEARTBEAT_STATE};

pub const CONTRACT_NAME: &str = "crates.io:xclock-heartbeat-supervisor";
pub const CONTRACT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Teto de gás por contrato imposto pelo EndBlocker Juno `x/clock` v2.
pub const JUNO_XCLOCK_V2_MAX_GAS: u64 = 100_000;

/// TTL máximo padrão (em segundos) entre batimentos do `x/clock` v2 (5 blocos Juno de ~6s).
pub const DEFAULT_MAX_HEARTBEAT_TTL_SECS: u64 = 30;

/// Deriva temporal OOD máxima padrão (em segundos) aceita pelo envelope operacional.
pub const DEFAULT_MAX_OOD_DRIFT_SECS: u64 = 15;

/// Código de decisão canônico quando o envelope operacional está saudável.
pub const DECISION_HEALTHY: &str = "HEALTHY";

/// Código de decisão canônico fail-closed quando o relógio sai da janela válida.
pub const DECISION_REJECTED_INDETERMINATE: &str = "REJECTED_INDETERMINATE";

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

    let liveness_envelope = msg.liveness_envelope.unwrap_or(LivenessEnvelopeConfig {
        max_heartbeat_ttl_secs: DEFAULT_MAX_HEARTBEAT_TTL_SECS,
        max_ood_drift_secs: DEFAULT_MAX_OOD_DRIFT_SECS,
    });
    if liveness_envelope.max_heartbeat_ttl_secs == 0 {
        return Err(ContractError::InvalidLivenessEnvelope {
            max_heartbeat_ttl_secs: liveness_envelope.max_heartbeat_ttl_secs,
        });
    }

    CONFIG.save(
        deps.storage,
        &Config {
            admin: admin.clone(),
            max_endblocker_gas,
            liveness_envelope: liveness_envelope.clone(),
        },
    )?;
    HEARTBEAT_STATE.save(deps.storage, &HeartbeatState::default())?;

    Ok(Response::new()
        .add_attribute("action", "instantiate")
        .add_attribute("admin", admin)
        .add_attribute("max_endblocker_gas", max_endblocker_gas.to_string())
        .add_attribute(
            "max_heartbeat_ttl_secs",
            liveness_envelope.max_heartbeat_ttl_secs.to_string(),
        )
        .add_attribute(
            "max_ood_drift_secs",
            liveness_envelope.max_ood_drift_secs.to_string(),
        ))
}

/// Ponto de entrada `sudo` invocado exclusivamente pelo módulo Juno `x/clock` v2.
#[cfg_attr(not(feature = "library"), entry_point)]
pub fn sudo(deps: DepsMut, env: Env, msg: SudoMsg) -> Result<Response, ContractError> {
    match msg {
        SudoMsg::ClockEndBlock { hash } => sudo_clock_end_block(deps, env, hash),
        SudoMsg::Unjail {} => sudo_unjail(deps, env),
    }
}

/// Executa atualização `O(1)` de heartbeat sem loops, vetores dinâmicos ou submensagens.
fn sudo_clock_end_block(deps: DepsMut, env: Env, hash: String) -> Result<Response, ContractError> {
    if hash.is_empty() || hash.len() > MAX_BLOCK_HASH_LEN {
        return Err(ContractError::InvalidBlockHash {
            max_len: MAX_BLOCK_HASH_LEN,
        });
    }

    let config = CONFIG.load(deps.storage)?;
    let mut state = HEARTBEAT_STATE.load(deps.storage)?;
    if state.tick_count > 0 && env.block.height < state.last_block_height {
        return Err(ContractError::NonMonotonicBlockHeight {
            provided: env.block.height,
            last: state.last_block_height,
        });
    }

    let now = env.block.time.seconds();
    let max_ttl = config.liveness_envelope.max_heartbeat_ttl_secs;

    if state.unjail_recovery_pending {
        let valid_post_unjail_tick = env.block.height >= state.last_unjail_height
            && now >= state.last_unjail_time
            && now.saturating_sub(state.last_unjail_time) <= max_ttl
            && (state.tick_count == 0 || now >= state.last_block_time);
        if valid_post_unjail_tick {
            state.jailed_since = None;
            state.unjail_recovery_pending = false;
            state.last_ood_drift_secs = 0;
            state.last_block_time = now;
        } else {
            state.last_ood_drift_secs = if now < state.last_unjail_time
                || (state.tick_count > 0 && now < state.last_block_time)
            {
                state
                    .last_unjail_time
                    .saturating_sub(now)
                    .max(state.last_block_time.saturating_sub(now))
            } else {
                now.saturating_sub(state.last_unjail_time)
                    .saturating_sub(max_ttl)
            };
            if now >= state.last_block_time {
                state.last_block_time = now;
            }
        }
    } else if state.jailed_since.is_some() {
        // Contrato em jail não pode limpar o estado sem passar por Sudo(Unjail) primeiro.
        if now < state.last_block_time {
            state.last_ood_drift_secs = state.last_block_time.saturating_sub(now);
        } else {
            state.last_block_time = now;
        }
    } else if state.tick_count == 0 {
        state.last_block_time = now;
        state.last_ood_drift_secs = 0;
    } else if now < state.last_block_time {
        state.last_ood_drift_secs = state.last_block_time.saturating_sub(now);
    } else {
        let elapsed = now.saturating_sub(state.last_block_time);
        if elapsed > max_ttl {
            state.jailed_since = Some(state.last_block_time.saturating_add(max_ttl));
            state.last_ood_drift_secs = elapsed.saturating_sub(max_ttl);
        } else {
            state.last_ood_drift_secs = 0;
        }
        state.last_block_time = now;
    }

    state.tick_count = state.tick_count.saturating_add(1);
    state.last_block_height = env.block.height;
    state.last_hash = hash;

    HEARTBEAT_STATE.save(deps.storage, &state)?;

    Ok(Response::new()
        .add_attribute("action", "clock_end_block")
        .add_attribute("tick_count", state.tick_count.to_string())
        .add_attribute("block_height", state.last_block_height.to_string()))
}

/// Recupera o contrato de prisão permanente no `x/clock` v2 via `junod tx clock unjail`.
/// Exige um novo `ClockEndBlock` válido subsequente antes de liberar `ClockLivenessStatus::Healthy`.
fn sudo_unjail(deps: DepsMut, env: Env) -> Result<Response, ContractError> {
    let mut state = HEARTBEAT_STATE.load(deps.storage)?;
    let now = env.block.time.seconds();

    state.unjail_count = state.unjail_count.saturating_add(1);
    state.last_unjail_height = env.block.height;
    state.last_unjail_time = now;
    if state.jailed_since.is_none() {
        state.jailed_since = Some(now);
    }
    state.unjail_recovery_pending = true;

    HEARTBEAT_STATE.save(deps.storage, &state)?;

    Ok(Response::new()
        .add_attribute("action", "unjail")
        .add_attribute("unjail_count", state.unjail_count.to_string())
        .add_attribute("unjail_height", state.last_unjail_height.to_string())
        .add_attribute("unjail_recovery_pending", "true"))
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn query(deps: Deps, _env: Env, msg: QueryMsg) -> StdResult<Binary> {
    match msg {
        QueryMsg::EvaluateLivenessEnvelope { now_secs } => {
            to_json_binary(&query_evaluate_liveness_envelope(deps, now_secs)?)
        }
        QueryMsg::JailRecoveryCapability {} => {
            to_json_binary(&query_jail_recovery_capability(deps)?)
        }
    }
}

fn evaluate_liveness_status(
    config: &Config,
    state: &HeartbeatState,
    now_secs: u64,
) -> ClockLivenessStatus {
    let env_cfg = &config.liveness_envelope;
    if env_cfg.max_heartbeat_ttl_secs == 0 {
        return ClockLivenessStatus::RejectedIndeterminate {
            reason: "invalid_envelope_ttl: max_heartbeat_ttl_secs deve ser maior que zero"
                .to_string(),
        };
    }

    if state.unjail_recovery_pending {
        return ClockLivenessStatus::RejectedIndeterminate {
            reason: format!(
                "unjail_recovery_pending: contrato saiu de jail em {}s e aguarda novo heartbeat válido",
                state.last_unjail_time
            ),
        };
    }

    if let Some(jailed_since) = state.jailed_since {
        return ClockLivenessStatus::RejectedIndeterminate {
            reason: format!(
                "contract_jailed: contrato em estado de jail desde {}s sem recuperação via Sudo(Unjail) + heartbeat",
                jailed_since
            ),
        };
    }

    if state.tick_count == 0 {
        return ClockLivenessStatus::RejectedIndeterminate {
            reason: "no_heartbeat_recorded: nenhum batimento ClockEndBlock registrado".to_string(),
        };
    }

    if state.last_ood_drift_secs > env_cfg.max_ood_drift_secs {
        return ClockLivenessStatus::RejectedIndeterminate {
            reason: format!(
                "ood_temporal_drift_exceeded: deriva registrada {}s excede limite {}s",
                state.last_ood_drift_secs, env_cfg.max_ood_drift_secs
            ),
        };
    }

    if now_secs < state.last_block_time {
        let query_drift = state.last_block_time.saturating_sub(now_secs);
        if query_drift > env_cfg.max_ood_drift_secs {
            return ClockLivenessStatus::RejectedIndeterminate {
                reason: format!(
                    "ood_temporal_drift_exceeded: relógio consultado {}s atrás do último batimento (limite {}s)",
                    query_drift, env_cfg.max_ood_drift_secs
                ),
            };
        }
    } else {
        let elapsed = now_secs.saturating_sub(state.last_block_time);
        if elapsed > env_cfg.max_heartbeat_ttl_secs {
            return ClockLivenessStatus::RejectedIndeterminate {
                reason: format!(
                    "heartbeat_ttl_expired: último batimento há {}s excede TTL máximo {}s",
                    elapsed, env_cfg.max_heartbeat_ttl_secs
                ),
            };
        }
    }

    ClockLivenessStatus::Healthy
}

fn query_evaluate_liveness_envelope(
    deps: Deps,
    now_secs: u64,
) -> StdResult<LivenessEnvelopeResponse> {
    let config = CONFIG.load(deps.storage)?;
    let state = HEARTBEAT_STATE.load(deps.storage)?;
    let status = evaluate_liveness_status(&config, &state, now_secs);
    let decision_code = match &status {
        ClockLivenessStatus::Healthy => DECISION_HEALTHY.to_string(),
        ClockLivenessStatus::RejectedIndeterminate { .. } => {
            DECISION_REJECTED_INDETERMINATE.to_string()
        }
    };

    Ok(LivenessEnvelopeResponse {
        status,
        decision_code,
        evaluated_at_secs: now_secs,
        envelope: config.liveness_envelope,
        tick_count: state.tick_count,
        last_block_height: state.last_block_height,
        last_block_time: state.last_block_time,
        last_hash: state.last_hash,
        unjail_count: state.unjail_count,
        last_unjail_height: state.last_unjail_height,
        last_unjail_time: state.last_unjail_time,
        jailed_since: state.jailed_since,
        unjail_recovery_pending: state.unjail_recovery_pending,
        last_ood_drift_secs: state.last_ood_drift_secs,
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
                liveness_envelope: None,
            },
        )
        .unwrap();
        assert!(res.messages.is_empty());

        let eval: LivenessEnvelopeResponse = from_json(
            query(
                deps.as_ref(),
                env.clone(),
                QueryMsg::EvaluateLivenessEnvelope {
                    now_secs: env.block.time.seconds(),
                },
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(eval.tick_count, 0);
        assert_eq!(eval.last_block_height, 0);
        assert_eq!(eval.last_block_time, 0);
        assert_eq!(eval.last_hash, "");
        assert_eq!(eval.unjail_count, 0);
        assert_eq!(eval.decision_code, DECISION_REJECTED_INDETERMINATE);
        assert!(matches!(
            eval.status,
            ClockLivenessStatus::RejectedIndeterminate { .. }
        ));
        assert_eq!(
            eval.envelope,
            LivenessEnvelopeConfig {
                max_heartbeat_ttl_secs: DEFAULT_MAX_HEARTBEAT_TTL_SECS,
                max_ood_drift_secs: DEFAULT_MAX_OOD_DRIFT_SECS,
            }
        );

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
                liveness_envelope: None,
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
    fn instantiate_rejects_zero_heartbeat_ttl() {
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
                max_endblocker_gas: None,
                liveness_envelope: Some(LivenessEnvelopeConfig {
                    max_heartbeat_ttl_secs: 0,
                    max_ood_drift_secs: 10,
                }),
            },
        )
        .unwrap_err();
        assert_eq!(
            err,
            ContractError::InvalidLivenessEnvelope {
                max_heartbeat_ttl_secs: 0,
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
                liveness_envelope: None,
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

        let eval: LivenessEnvelopeResponse = from_json(
            query(
                deps.as_ref(),
                env.clone(),
                QueryMsg::EvaluateLivenessEnvelope {
                    now_secs: 1_700_000_110,
                },
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(eval.status, ClockLivenessStatus::Healthy);
        assert_eq!(eval.decision_code, DECISION_HEALTHY);
        assert_eq!(eval.tick_count, 2);
        assert_eq!(eval.last_block_height, 101);
        assert_eq!(eval.last_block_time, 1_700_000_106);
        assert_eq!(eval.last_hash, hash2);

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
                liveness_envelope: None,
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
                    liveness_envelope: None,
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

        // Antes do novo heartbeat válido após unjail, envelope deve rejeitar fail-closed.
        let now_secs = app.block_info().time.seconds();
        let pending_eval: LivenessEnvelopeResponse = app
            .wrap()
            .query_wasm_smart(
                contract_addr.clone(),
                &QueryMsg::EvaluateLivenessEnvelope { now_secs },
            )
            .unwrap();
        assert_eq!(pending_eval.decision_code, DECISION_REJECTED_INDETERMINATE);
        assert!(pending_eval.unjail_recovery_pending);

        // Retoma ticks EndBlocker após unjail.
        app.wasm_sudo(
            contract_addr.clone(),
            &SudoMsg::ClockEndBlock {
                hash: "deadbeef".repeat(8),
            },
        )
        .unwrap();

        let eval: LivenessEnvelopeResponse = app
            .wrap()
            .query_wasm_smart(
                contract_addr,
                &QueryMsg::EvaluateLivenessEnvelope { now_secs },
            )
            .unwrap();
        assert_eq!(eval.status, ClockLivenessStatus::Healthy);
        assert_eq!(eval.decision_code, DECISION_HEALTHY);
        assert_eq!(eval.unjail_count, 1);
        assert_eq!(eval.tick_count, 1);
        assert_eq!(eval.last_hash, "deadbeef".repeat(8));
        assert!(!eval.unjail_recovery_pending);
        assert_eq!(eval.jailed_since, None);
    }
}
