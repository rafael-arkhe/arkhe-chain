use cosmwasm_std::{Addr, Empty, Response, Timestamp};
use cw_multi_test::{App, ContractWrapper, Executor};

use xclock_heartbeat_supervisor::contract::{
    instantiate, query, sudo, DECISION_HEALTHY, DECISION_REJECTED_INDETERMINATE,
    JUNO_XCLOCK_V2_MAX_GAS,
};
use xclock_heartbeat_supervisor::msg::{
    ClockLivenessStatus, InstantiateMsg, LivenessEnvelopeConfig, LivenessEnvelopeResponse,
    QueryMsg, SudoMsg,
};
use xclock_heartbeat_supervisor::ContractError;

fn setup_supervisor(
    max_heartbeat_ttl_secs: u64,
    max_ood_drift_secs: u64,
    start_height: u64,
    start_time_secs: u64,
) -> (App, Addr) {
    let mut app = App::default();
    app.update_block(|block| {
        block.height = start_height;
        block.time = Timestamp::from_seconds(start_time_secs);
    });

    let code = ContractWrapper::new(
        |_deps, _env, _info, _msg: Empty| -> Result<Response, ContractError> {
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
                liveness_envelope: Some(LivenessEnvelopeConfig {
                    max_heartbeat_ttl_secs,
                    max_ood_drift_secs,
                }),
                ..InstantiateMsg::default()
            },
            &[],
            "xclock-heartbeat-supervisor",
            None,
        )
        .unwrap();

    (app, contract_addr)
}

fn evaluate(app: &App, contract_addr: &Addr, now_secs: u64) -> LivenessEnvelopeResponse {
    app.wrap()
        .query_wasm_smart(
            contract_addr.clone(),
            &QueryMsg::EvaluateLivenessEnvelope { now_secs },
        )
        .unwrap()
}

fn assert_rejected_indeterminate(resp: &LivenessEnvelopeResponse, expected_reason_prefix: &str) {
    assert_eq!(resp.decision_code, DECISION_REJECTED_INDETERMINATE);
    match &resp.status {
        ClockLivenessStatus::RejectedIndeterminate { reason } => {
            assert!(
                reason.starts_with(expected_reason_prefix),
                "esperado motivo com prefixo '{expected_reason_prefix}', obtido: '{reason}'"
            );
        }
        ClockLivenessStatus::Healthy => {
            panic!("esperado REJECTED_INDETERMINATE ({expected_reason_prefix}), obtido Healthy");
        }
    }
}

/// Teste consumidor (ActionGate / relayer): valida falha fechada com `REJECTED_INDETERMINATE`
/// em expiração de TTL, estado de jail / unjail sem novo heartbeat válido e deriva temporal OOD.
#[test]
fn test_rejects_indeterminate_on_expired_ttl_jail_and_ood_drift() {
    let base_time = 1_700_000_000u64;
    let max_ttl = 30u64;
    let max_ood_drift = 10u64;
    let (mut app, contract_addr) = setup_supervisor(max_ttl, max_ood_drift, 1_000, base_time);

    // 1. Sem batimento inicial -> fail-closed REJECTED_INDETERMINATE.
    let initial = evaluate(&app, &contract_addr, base_time);
    assert_rejected_indeterminate(&initial, "no_heartbeat_recorded");

    // 2. Primeiro batimento válido -> Healthy dentro da janela TTL.
    app.wasm_sudo(
        contract_addr.clone(),
        &SudoMsg::ClockEndBlock {
            hash: "11".repeat(32),
        },
    )
    .unwrap();
    let healthy = evaluate(&app, &contract_addr, base_time + max_ttl);
    assert_eq!(healthy.status, ClockLivenessStatus::Healthy);
    assert_eq!(healthy.decision_code, DECISION_HEALTHY);
    assert_eq!(healthy.jailed_since, None);
    assert_eq!(healthy.last_ood_drift_secs, 0);

    // 3. Expiração de TTL (now_secs - last_block_time > max_heartbeat_ttl_secs) -> REJECTED_INDETERMINATE.
    let expired = evaluate(&app, &contract_addr, base_time + max_ttl + 1);
    assert_rejected_indeterminate(&expired, "heartbeat_ttl_expired");

    // 4. Deriva temporal OOD na consulta (relógio do consumidor atrasado além de max_ood_drift_secs).
    let query_ood = evaluate(&app, &contract_addr, base_time - max_ood_drift - 1);
    assert_rejected_indeterminate(&query_ood, "ood_temporal_drift_exceeded");

    // 5. Violação de TTL entre ticks sem Sudo(Unjail) marca `jailed_since` e bloqueia retorno a Healthy.
    let outage_time = base_time + max_ttl + 25;
    app.update_block(|block| {
        block.height = 1_010;
        block.time = Timestamp::from_seconds(outage_time);
    });
    app.wasm_sudo(
        contract_addr.clone(),
        &SudoMsg::ClockEndBlock {
            hash: "22".repeat(32),
        },
    )
    .unwrap();
    let jailed = evaluate(&app, &contract_addr, outage_time);
    assert_rejected_indeterminate(&jailed, "contract_jailed");
    assert_eq!(jailed.jailed_since, Some(base_time + max_ttl));
    assert_eq!(jailed.last_ood_drift_secs, 25);

    // Novo tick sem Sudo(Unjail) NÃO limpa o estado de jail.
    app.update_block(|block| {
        block.height = 1_011;
        block.time = Timestamp::from_seconds(outage_time + 6);
    });
    app.wasm_sudo(
        contract_addr.clone(),
        &SudoMsg::ClockEndBlock {
            hash: "33".repeat(32),
        },
    )
    .unwrap();
    let still_jailed = evaluate(&app, &contract_addr, outage_time + 6);
    assert_rejected_indeterminate(&still_jailed, "contract_jailed");

    // 6. Sudo(Unjail) sozinho ainda mantém REJECTED_INDETERMINATE até chegar novo heartbeat válido.
    let unjail_time = outage_time + 12;
    app.update_block(|block| {
        block.height = 1_012;
        block.time = Timestamp::from_seconds(unjail_time);
    });
    app.wasm_sudo(contract_addr.clone(), &SudoMsg::Unjail {})
        .unwrap();
    let unjail_pending = evaluate(&app, &contract_addr, unjail_time);
    assert_rejected_indeterminate(&unjail_pending, "unjail_recovery_pending");
    assert!(unjail_pending.unjail_recovery_pending);
    assert_eq!(unjail_pending.unjail_count, 1);

    // 7. Novo heartbeat válido após Sudo(Unjail) restaura Healthy e zera jail/deriva.
    let recovered_time = unjail_time + 6;
    app.update_block(|block| {
        block.height = 1_013;
        block.time = Timestamp::from_seconds(recovered_time);
    });
    app.wasm_sudo(
        contract_addr.clone(),
        &SudoMsg::ClockEndBlock {
            hash: "44".repeat(32),
        },
    )
    .unwrap();
    let recovered = evaluate(&app, &contract_addr, recovered_time + 5);
    assert_eq!(recovered.status, ClockLivenessStatus::Healthy);
    assert_eq!(recovered.decision_code, DECISION_HEALTHY);
    assert_eq!(recovered.jailed_since, None);
    assert!(!recovered.unjail_recovery_pending);
    assert_eq!(recovered.last_ood_drift_secs, 0);

    // 8. Deriva temporal OOD no EndBlocker (regressão de timestamp acima de max_ood_drift_secs).
    app.update_block(|block| {
        block.height = 1_014;
        block.time = Timestamp::from_seconds(recovered_time - max_ood_drift - 4);
    });
    app.wasm_sudo(
        contract_addr.clone(),
        &SudoMsg::ClockEndBlock {
            hash: "55".repeat(32),
        },
    )
    .unwrap();
    let block_ood = evaluate(&app, &contract_addr, recovered_time);
    assert_rejected_indeterminate(&block_ood, "ood_temporal_drift_exceeded");
    assert_eq!(block_ood.last_ood_drift_secs, max_ood_drift + 4);
}
