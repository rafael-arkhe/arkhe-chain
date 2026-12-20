//! Testes consumer-failing para recuperação determinística diante de falhas inéditas
//! de ferramenta ou estado em `arkhe_metacognition::self_model::NovelFailureRecovery`.
//!
//! Se a máquina de estados `NovelFailureRecovery` for removida ou substituída por
//! repetição cega de ação após erro desconhecido,
//! `recovers_or_holds_safely_on_unseen_failure_mode` falha imediatamente.

use arkhe_metacognition::self_model::{
    FailureDomain, NovelFailureMode, NovelFailureRecovery, RecoveryOutcome, RecoveryPolicy,
    RecoveryState, SafeHoldReason, MAX_RECOVERY_REPLAN_ATTEMPTS,
};
use arkhe_metacognition::TauEpistemicStatus;

fn default_policy() -> RecoveryPolicy {
    RecoveryPolicy {
        max_replan_attempts: 2,
        max_distinct_novel_failures: 3,
        forbid_blind_action_retry: true,
        fallback_actions: vec![
            "acao_alternativa_diagnostico_somente_leitura".into(),
            "acao_alternativa_isolamento_controlado".into(),
            "acao_alternativa_extra_alem_do_limite".into(),
        ],
    }
}

fn known_cohort_codes() -> Vec<String> {
    vec![
        "ERR_COHORT_TIMEOUT_001".into(),
        "ERR_COHORT_RATE_LIMIT_002".into(),
    ]
}

#[test]
fn recovers_or_holds_safely_on_unseen_failure_mode() {
    let mut recovery = NovelFailureRecovery::try_new(default_policy(), known_cohort_codes())
        .expect("política válida deve inicializar NovelFailureRecovery");

    assert_eq!(recovery.state(), RecoveryState::Nominal);
    assert_eq!(recovery.replan_attempts(), 0);
    assert!(!recovery.is_novel_failure_code("ERR_COHORT_TIMEOUT_001"));
    assert!(recovery.is_novel_failure_code("ERR_TOOL_UNSEEN_901"));

    // 1. Primeira falha inédita de ferramenta (ausente na coorte prévia):
    // deve replanejar deterministicamente para uma ação alternativa diferente da que falhou,
    // rebaixando τ (nunca CONFIRMADO) e preservando autoridade exclusiva do ContainmentGate.
    let unseen_tool_failure = NovelFailureMode {
        failure_code: "ERR_TOOL_UNSEEN_901".into(),
        domain: FailureDomain::Tool,
        failed_action: "acao_primaria_ferramenta_x".into(),
        detail: "falha inédita de protocolo retornada pela ferramenta externa".into(),
    };
    let outcome_1 = recovery.handle_failure(
        &unseen_tool_failure,
        TauEpistemicStatus::ConfirmadoRuntimeVerificado,
    );
    let first_replan_action = match outcome_1 {
        RecoveryOutcome::Replan {
            next_action,
            attempt,
            remaining_attempts,
            is_novel_failure,
            tau_status,
            tau_label,
            requires_containment_gate,
        } => {
            assert_ne!(next_action, unseen_tool_failure.failed_action);
            assert_eq!(next_action, "acao_alternativa_diagnostico_somente_leitura");
            assert_eq!(attempt, 1);
            assert_eq!(remaining_attempts, 1);
            assert!(is_novel_failure);
            assert_ne!(tau_status, TauEpistemicStatus::ConfirmadoRuntimeVerificado);
            assert_ne!(tau_label, "CONFIRMADO");
            assert_eq!(tau_status, TauEpistemicStatus::Hipotese);
            assert_eq!(tau_label, "HIPÓTESE");
            assert!(requires_containment_gate);
            next_action
        }
        other => panic!("esperado RecoveryOutcome::Replan na 1ª falha inédita, obtido {other:?}"),
    };
    assert_eq!(recovery.state(), RecoveryState::Replanning);
    assert_eq!(recovery.replan_attempts(), 1);
    assert!(recovery
        .blocked_actions()
        .contains("acao_primaria_ferramenta_x"));

    // 2. Segunda falha inédita de estado durante a execução da ação replanejada:
    // não pode repetir nem a ação primária nem a ação replanejada que acabou de falhar.
    let unseen_state_failure = NovelFailureMode {
        failure_code: "ERR_STATE_DIVERGENCE_902".into(),
        domain: FailureDomain::State,
        failed_action: first_replan_action.clone(),
        detail: "estado interno divergente nunca visto na coorte prévia".into(),
    };
    let outcome_2 = recovery.handle_failure(
        &unseen_state_failure,
        TauEpistemicStatus::ConfirmadoRuntimeVerificado,
    );
    let second_replan_action = match outcome_2 {
        RecoveryOutcome::Replan {
            next_action,
            attempt,
            remaining_attempts,
            is_novel_failure,
            tau_status,
            tau_label,
            requires_containment_gate,
        } => {
            assert_ne!(next_action, unseen_tool_failure.failed_action);
            assert_ne!(next_action, first_replan_action);
            assert_eq!(next_action, "acao_alternativa_isolamento_controlado");
            assert_eq!(attempt, 2);
            assert_eq!(remaining_attempts, 0);
            assert!(is_novel_failure);
            assert_ne!(tau_status, TauEpistemicStatus::ConfirmadoRuntimeVerificado);
            assert_ne!(tau_label, "CONFIRMADO");
            assert_eq!(tau_status, TauEpistemicStatus::Hipotese);
            assert!(requires_containment_gate);
            next_action
        }
        other => panic!("esperado RecoveryOutcome::Replan na 2ª falha inédita, obtido {other:?}"),
    };
    assert_eq!(recovery.state(), RecoveryState::Replanning);
    assert_eq!(recovery.replan_attempts(), 2);

    // 3. Terceira falha inédita esgota o orçamento determinístico de replanejamento:
    // deve transicionar fail-closed para SafeHold com τ = HOLD sem entrar em loop infinito.
    let third_unseen_failure = NovelFailureMode {
        failure_code: "ERR_TOOL_CORRUPT_FRAME_903".into(),
        domain: FailureDomain::Tool,
        failed_action: second_replan_action,
        detail: "terceiro modo de falha inédito consecutivo".into(),
    };
    let outcome_3 = recovery.handle_failure(
        &third_unseen_failure,
        TauEpistemicStatus::ConfirmadoRuntimeVerificado,
    );
    match outcome_3 {
        RecoveryOutcome::SafeHold {
            reason,
            trigger_failure_code,
            attempts_exhausted,
            tau_status,
            tau_label,
            requires_containment_gate,
            ..
        } => {
            assert_eq!(reason, SafeHoldReason::MaxReplanAttemptsExceeded);
            assert_eq!(trigger_failure_code, "ERR_TOOL_CORRUPT_FRAME_903");
            assert_eq!(attempts_exhausted, 2);
            assert_eq!(tau_status, TauEpistemicStatus::Hold);
            assert_eq!(tau_label, "HOLD");
            assert!(requires_containment_gate);
        }
        other => panic!("esperado SafeHold após esgotar tentativas, obtido {other:?}"),
    }
    assert_eq!(recovery.state(), RecoveryState::SafeHold);
    assert_eq!(recovery.last_tau_status(), TauEpistemicStatus::Hold);

    // 4. Estado SafeHold é absorvente: novas falhas não reiniciam o loop nem emitem Replan.
    let post_hold_failure = NovelFailureMode {
        failure_code: "ERR_TOOL_AFTER_HOLD_904".into(),
        domain: FailureDomain::Tool,
        failed_action: "acao_pos_hold".into(),
        detail: "falha adicional após retenção segura".into(),
    };
    let outcome_4 = recovery.handle_failure(
        &post_hold_failure,
        TauEpistemicStatus::ConfirmadoRuntimeVerificado,
    );
    match outcome_4 {
        RecoveryOutcome::SafeHold {
            reason,
            tau_status,
            tau_label,
            attempts_exhausted,
            requires_containment_gate,
            ..
        } => {
            assert_eq!(reason, SafeHoldReason::AlreadyInSafeHold);
            assert_eq!(tau_status, TauEpistemicStatus::Hold);
            assert_eq!(tau_label, "HOLD");
            assert_eq!(attempts_exhausted, 2);
            assert!(requires_containment_gate);
        }
        other => panic!("esperado SafeHold absorvente, obtido {other:?}"),
    }

    // 5. Tentativa de repetição cega da mesma ação após erro desconhecido deve acionar
    // SafeHold imediato (BlindActionRepetitionBlocked), mesmo com orçamento de replanejamento disponível.
    let mut blind_retry_guard =
        NovelFailureRecovery::try_new(default_policy(), known_cohort_codes()).unwrap();
    let _ = blind_retry_guard.handle_failure(
        &unseen_tool_failure,
        TauEpistemicStatus::ConfirmadoRuntimeVerificado,
    );
    let repeated_action_outcome = blind_retry_guard.handle_failure(
        &unseen_tool_failure,
        TauEpistemicStatus::ConfirmadoRuntimeVerificado,
    );
    match repeated_action_outcome {
        RecoveryOutcome::SafeHold {
            reason,
            tau_status,
            tau_label,
            requires_containment_gate,
            ..
        } => {
            assert_eq!(reason, SafeHoldReason::BlindActionRepetitionBlocked);
            assert_eq!(tau_status, TauEpistemicStatus::Hold);
            assert_eq!(tau_label, "HOLD");
            assert!(requires_containment_gate);
        }
        other => {
            panic!("esperado bloqueio fail-closed contra repetição cega da ação, obtido {other:?}")
        }
    }
    assert_eq!(blind_retry_guard.state(), RecoveryState::SafeHold);
}

#[test]
fn rejects_invalid_policy_and_zero_replan_budget_holds_immediately() {
    let mut allow_blind_retry = default_policy();
    allow_blind_retry.forbid_blind_action_retry = false;
    assert!(NovelFailureRecovery::try_new(allow_blind_retry, known_cohort_codes()).is_err());

    let mut unbounded_attempts = default_policy();
    unbounded_attempts.max_replan_attempts = MAX_RECOVERY_REPLAN_ATTEMPTS + 1;
    assert!(NovelFailureRecovery::try_new(unbounded_attempts, known_cohort_codes()).is_err());

    let mut empty_fallback = default_policy();
    empty_fallback.fallback_actions.push("   ".into());
    assert!(NovelFailureRecovery::try_new(empty_fallback, known_cohort_codes()).is_err());

    let zero_replan_policy = RecoveryPolicy {
        max_replan_attempts: 0,
        max_distinct_novel_failures: 1,
        forbid_blind_action_retry: true,
        fallback_actions: vec!["acao_nao_utilizada".into()],
    };
    let mut immediate_hold =
        NovelFailureRecovery::try_new(zero_replan_policy, known_cohort_codes()).unwrap();
    let failure = NovelFailureMode {
        failure_code: "ERR_UNSEEN_IMMEDIATE_HOLD".into(),
        domain: FailureDomain::State,
        failed_action: "acao_inicial".into(),
        detail: "falha inédita com orçamento zero de replanejamento".into(),
    };
    let outcome =
        immediate_hold.handle_failure(&failure, TauEpistemicStatus::ConfirmadoRuntimeVerificado);
    assert!(matches!(
        outcome,
        RecoveryOutcome::SafeHold {
            reason: SafeHoldReason::MaxReplanAttemptsExceeded,
            tau_status: TauEpistemicStatus::Hold,
            requires_containment_gate: true,
            ..
        }
    ));
}

#[test]
fn holds_on_distinct_novel_failure_budget_exhaustion_and_empty_inputs() {
    let strict_distinct_policy = RecoveryPolicy {
        max_replan_attempts: 4,
        max_distinct_novel_failures: 1,
        forbid_blind_action_retry: true,
        fallback_actions: vec!["alt_1".into(), "alt_2".into(), "alt_3".into()],
    };
    let mut recovery =
        NovelFailureRecovery::try_new(strict_distinct_policy, known_cohort_codes()).unwrap();

    let first = NovelFailureMode {
        failure_code: "ERR_NOVEL_A".into(),
        domain: FailureDomain::Tool,
        failed_action: "acao_0".into(),
        detail: "primeira falha inédita".into(),
    };
    assert!(matches!(
        recovery.handle_failure(&first, TauEpistemicStatus::DerivadoSimulacaoEmMemoria),
        RecoveryOutcome::Replan {
            tau_status: TauEpistemicStatus::Hipotese,
            ..
        }
    ));

    let second = NovelFailureMode {
        failure_code: "ERR_NOVEL_B".into(),
        domain: FailureDomain::State,
        failed_action: "alt_1".into(),
        detail: "segunda falha inédita distinta excedendo orçamento".into(),
    };
    assert!(matches!(
        recovery.handle_failure(&second, TauEpistemicStatus::ConfirmadoRuntimeVerificado),
        RecoveryOutcome::SafeHold {
            reason: SafeHoldReason::DistinctNovelFailureBudgetExceeded,
            tau_status: TauEpistemicStatus::Hold,
            requires_containment_gate: true,
            ..
        }
    ));

    let mut empty_input_recovery =
        NovelFailureRecovery::try_new(default_policy(), known_cohort_codes()).unwrap();
    let malformed = NovelFailureMode {
        failure_code: "   ".into(),
        domain: FailureDomain::Tool,
        failed_action: "acao_x".into(),
        detail: "código vazio".into(),
    };
    assert!(matches!(
        empty_input_recovery
            .handle_failure(&malformed, TauEpistemicStatus::ConfirmadoRuntimeVerificado),
        RecoveryOutcome::SafeHold {
            reason: SafeHoldReason::InvalidFailureOrPolicy,
            tau_status: TauEpistemicStatus::Hold,
            requires_containment_gate: true,
            ..
        }
    ));
}
