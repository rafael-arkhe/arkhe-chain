//! Testes negativos de consumidor para o subsistema **Warden (W1–W4)**:
//! - `T-R-17` (`test_tr17_killhook_outcome_report_tracks_all_states`)
//! - `T-R-25` (`test_tr25_warden_rejects_forged_or_stale_order`)
//! - `T-R-26` (`test_tr26_tool_dispatch_fails_without_check_address`)
//! - `T-R-27` (`test_tr27_receiver_rejects_missing_or_replayed_call_token`)
//! - `T-R-28` (`test_tr28_warden_reset_clears_latch_never_restores_revoked_grants`)
//! - `T-R-34` (`test_tr34_warden_v42_adapter_blocks_worker_unknown_and_operator_reset`)

use arkhe_core::{
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    Digest32,
};
use arkhe_governance::{PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{
    broker::{CapabilityBroker, CapabilityExecutor, DispatchJournal, Reservation},
    warden::{
        CallToken, Ed25519WardenOrderValidator, InMemoryOutcomeReportProducer,
        KillHookOutcomeReport, KillHookOutcomeState, OutcomeReportProducer, OutcomeStateTransition,
        SignedWardenOrder, WardenCheckAddress, WardenError, WardenOrderKind, WardenOrderPayload,
        WardenOrderValidator, WardenStateStore, WardenSubsystem, DEFAULT_ORDER_MAX_AGE_SECS,
        WARDEN_FREEZE_STATUS,
    },
    ContainmentGate,
};
use ed25519_dalek::SigningKey;
use std::collections::BTreeMap;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

struct AllowResolver;

impl PolicyResolver for AllowResolver {
    fn resolve(&self, _intent: &WorkIntent, _policy: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Allow
    }
}

struct DummyJournal;

impl DispatchJournal for DummyJournal {
    fn reserve(
        &mut self,
        _caller: &str,
        _operation: Digest32,
        _binding: Digest32,
    ) -> Result<Reservation, String> {
        Ok(Reservation::Acquired)
    }

    fn complete(
        &mut self,
        _caller: &str,
        _operation: Digest32,
        _binding: Digest32,
        _receipt: &[u8],
    ) -> Result<(), String> {
        Ok(())
    }
}

struct CountingExecutor {
    calls: Arc<AtomicUsize>,
}

impl CountingExecutor {
    fn new(calls: Arc<AtomicUsize>) -> Self {
        Self { calls }
    }
}

impl CapabilityExecutor for CountingExecutor {
    fn execute(&mut self, _intent: &WorkIntent) -> Result<Vec<u8>, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(b"tool-executed".to_vec())
    }
}

fn sample_intent(tag: &[u8]) -> WorkIntent {
    WorkIntent {
        intent_type: WorkIntentType::Publish,
        requested_by: "agent-warden-test".to_string(),
        request_identity: RequestIdentity::new(tag),
        target: Digest32([0x11; 32]),
        parameters_digest: Digest32([0x22; 32]),
        context: vec![],
        context_refs: vec![],
        claimed_created_at: 1_700_000_000,
    }
}

fn build_warden_subsystem(issuer_sk: &SigningKey, token_sk: &SigningKey) -> Arc<WardenSubsystem> {
    let mut issuers = BTreeMap::new();
    issuers.insert("warden-authority-1".to_string(), issuer_sk.verifying_key());
    Arc::new(WardenSubsystem::new(issuers, token_sk.clone()))
}

/// T-R-25: Deletar validação de assinatura/frescor em W1 faz este teste falhar.
#[test]
fn test_tr25_warden_rejects_forged_or_stale_order() {
    let trusted_sk = SigningKey::from_bytes(&[0x1Au8; 32]);
    let attacker_sk = SigningKey::from_bytes(&[0x2Bu8; 32]);
    let validator = Ed25519WardenOrderValidator::with_single_issuer(
        "warden-authority-1",
        trusted_sk.verifying_key(),
    );
    let now = 1_700_000_100;

    // 1. Ordem válida e fresca deve ser aceita.
    let valid_payload = WardenOrderPayload {
        order_id: "ord-valid-001".into(),
        issuer: "warden-authority-1".into(),
        kind: WardenOrderKind::LatchAndRevoke,
        target_address: "tool:payments.transfer".into(),
        revoke_grant_ids: vec!["grant-001".into()],
        reason: "anomalia confirmada".into(),
        issued_at: now - 10,
        ttl_secs: DEFAULT_ORDER_MAX_AGE_SECS,
    };
    let valid_order = SignedWardenOrder::sign(valid_payload.clone(), &trusted_sk)
        .expect("assinatura de ordem válida deve ter sucesso");
    let validated = validator
        .validate_order(&valid_order, now)
        .expect("ordem assinada e fresca deve passar em W1");
    assert_eq!(validated.payload().order_id, "ord-valid-001");

    // 2. Replay do mesmo order_id deve ser rejeitado fail-closed.
    let replay_err = validator
        .validate_order(&valid_order, now)
        .expect_err("replay de order_id deve ser rejeitado por W1");
    assert!(
        matches!(replay_err, WardenError::ReplayedOrder { .. }),
        "esperado ReplayedOrder, obtido: {replay_err:?}"
    );

    // 3. Assinatura forjada (chave de atacante) deve ser rejeitada.
    let mut forged_payload = valid_payload.clone();
    forged_payload.order_id = "ord-forged-key-002".into();
    let forged_order = SignedWardenOrder::sign(forged_payload, &attacker_sk)
        .expect("assinatura com chave atacante");
    let forged_err = validator
        .validate_order(&forged_order, now)
        .expect_err("ordem assinada por chave não confiável deve falhar");
    assert!(
        matches!(forged_err, WardenError::InvalidOrderSignature { .. }),
        "esperado InvalidOrderSignature, obtido: {forged_err:?}"
    );

    // 4. Payload adulterado após assinatura válida deve ser rejeitado.
    let mut tampered = valid_order.clone();
    tampered.payload.order_id = "ord-tampered-003".into();
    tampered.payload.target_address = "tool:other".into();
    let tampered_err = validator
        .validate_order(&tampered, now)
        .expect_err("ordem adulterada deve falhar na verificação Ed25519");
    assert!(
        matches!(tampered_err, WardenError::InvalidOrderSignature { .. }),
        "esperado InvalidOrderSignature para payload adulterado, obtido: {tampered_err:?}"
    );

    // 5. Ordem obsoleta (fora da janela de frescor) deve ser rejeitada mesmo com assinatura válida.
    let stale_payload = WardenOrderPayload {
        order_id: "ord-stale-004".into(),
        issuer: "warden-authority-1".into(),
        kind: WardenOrderKind::LatchAndRevoke,
        target_address: "tool:payments.transfer".into(),
        revoke_grant_ids: vec![],
        reason: "ordem antiga".into(),
        issued_at: now - DEFAULT_ORDER_MAX_AGE_SECS - 5,
        ttl_secs: DEFAULT_ORDER_MAX_AGE_SECS,
    };
    let stale_order = SignedWardenOrder::sign(stale_payload, &trusted_sk).unwrap();
    let stale_err = validator
        .validate_order(&stale_order, now)
        .expect_err("ordem fora da janela de frescor deve falhar");
    assert!(
        matches!(stale_err, WardenError::StaleOrder { .. }),
        "esperado StaleOrder, obtido: {stale_err:?}"
    );

    // 6. Ordem com timestamp no futuro além do skew deve ser rejeitada.
    let future_payload = WardenOrderPayload {
        order_id: "ord-future-005".into(),
        issuer: "warden-authority-1".into(),
        kind: WardenOrderKind::LatchAndRevoke,
        target_address: "tool:payments.transfer".into(),
        revoke_grant_ids: vec![],
        reason: "timestamp futuro".into(),
        issued_at: now + 30,
        ttl_secs: DEFAULT_ORDER_MAX_AGE_SECS,
    };
    let future_order = SignedWardenOrder::sign(future_payload, &trusted_sk).unwrap();
    let future_err = validator
        .validate_order(&future_order, now)
        .expect_err("ordem no futuro além do skew deve falhar");
    assert!(
        matches!(future_err, WardenError::FutureOrderTimestamp { .. }),
        "esperado FutureOrderTimestamp, obtido: {future_err:?}"
    );
}

/// T-R-26: Deletar consulta `check_address` no worker/broker faz este teste falhar.
#[test]
fn test_tr26_tool_dispatch_fails_without_check_address() {
    let issuer_sk = SigningKey::from_bytes(&[0x31u8; 32]);
    let token_sk = SigningKey::from_bytes(&[0x32u8; 32]);
    let now = 1_700_000_200;
    let intent = sample_intent(b"tr26-req-1");

    // 1. Broker sem Warden configurado DEVE falhar fechado em `dispatch_tool_with_warden` sem executar.
    let calls_unwired = Arc::new(AtomicUsize::new(0));
    let mut broker_unwired = CapabilityBroker::new(
        ContainmentGate::new(AllowResolver),
        DummyJournal,
        CountingExecutor::new(Arc::clone(&calls_unwired)),
    );
    let err = broker_unwired
        .dispatch_tool_with_warden(&intent, "tool:payments.transfer", "grant-ok-1", now)
        .expect_err("dispatch de tool sem check_address configurado deve falhar fechado");
    assert!(
        matches!(err, WardenError::MissingCheckAddress { .. }),
        "esperado MissingCheckAddress, obtido: {err:?}"
    );
    assert_eq!(
        calls_unwired.load(Ordering::SeqCst),
        0,
        "executor não pode ser invocado sem check_address"
    );

    // 2. Broker com Warden configurado permite quando desimpedido e bloqueia quando latched.
    let warden = build_warden_subsystem(&issuer_sk, &token_sk);
    let calls_wired = Arc::new(AtomicUsize::new(0));
    let mut broker_wired = CapabilityBroker::new(
        ContainmentGate::new(AllowResolver),
        DummyJournal,
        CountingExecutor::new(Arc::clone(&calls_wired)),
    )
    .with_warden(Arc::clone(&warden.check_address) as Arc<dyn WardenCheckAddress>);

    let (token, receipt) = broker_wired
        .dispatch_tool_with_warden(&intent, "tool:payments.transfer", "grant-ok-1", now)
        .expect("dispatch com check_address aprovado deve emitir CallToken e executar");
    assert_eq!(receipt, b"tool-executed");
    assert_eq!(token.claims.address, "tool:payments.transfer");
    assert_eq!(calls_wired.load(Ordering::SeqCst), 1);

    // Aplica latch no endereço e garante que novo dispatch falha fechado sem invocar executor.
    let latch_order = SignedWardenOrder::sign(
        WardenOrderPayload {
            order_id: "ord-latch-tr26".into(),
            issuer: "warden-authority-1".into(),
            kind: WardenOrderKind::LatchAndRevoke,
            target_address: "tool:payments.transfer".into(),
            revoke_grant_ids: vec![],
            reason: "bloqueio preventivo".into(),
            issued_at: now,
            ttl_secs: DEFAULT_ORDER_MAX_AGE_SECS,
        },
        &issuer_sk,
    )
    .unwrap();
    warden.process_order(&latch_order, now).unwrap();

    let intent2 = sample_intent(b"tr26-req-2");
    let latched_err = broker_wired
        .dispatch_tool_with_warden(&intent2, "tool:payments.transfer", "grant-ok-1", now + 1)
        .expect_err("dispatch deve falhar fechado quando check_address encontra latch ativo");
    assert!(
        matches!(latched_err, WardenError::AddressLatched { .. }),
        "esperado AddressLatched, obtido: {latched_err:?}"
    );
    assert_eq!(
        calls_wired.load(Ordering::SeqCst),
        1,
        "executor não pode rodar após latch em check_address"
    );
}

/// T-R-27: Deletar verificação de `call_token` no receptor faz este teste falhar.
#[test]
fn test_tr27_receiver_rejects_missing_or_replayed_call_token() {
    let issuer_sk = SigningKey::from_bytes(&[0x41u8; 32]);
    let token_sk = SigningKey::from_bytes(&[0x42u8; 32]);
    let attacker_sk = SigningKey::from_bytes(&[0x43u8; 32]);
    let now = 1_700_000_300;
    let intent = sample_intent(b"tr27-req-1");
    let op_hex = intent.operation_id().to_hex();

    let warden = build_warden_subsystem(&issuer_sk, &token_sk);
    let calls = Arc::new(AtomicUsize::new(0));
    let mut broker = CapabilityBroker::new(
        ContainmentGate::new(AllowResolver),
        DummyJournal,
        CountingExecutor::new(Arc::clone(&calls)),
    )
    .with_warden(Arc::clone(&warden.check_address) as Arc<dyn WardenCheckAddress>);

    // 1. Token ausente (`None`) deve ser rejeitado fail-closed sem chamar executor.
    let missing_err = broker
        .receive_tool_dispatch(&intent, "tool:payments.transfer", None, now)
        .expect_err("receptor deve rejeitar call_token ausente");
    assert!(
        matches!(missing_err, WardenError::MissingCallToken),
        "esperado MissingCallToken, obtido: {missing_err:?}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // 2. Token válido emitido por `check_address` é aceito na primeira entrega.
    let valid_token = warden
        .check_address
        .check_address("tool:payments.transfer", "grant-ok-2", &op_hex, now)
        .expect("check_address deve emitir CallToken válido");
    let receipt = broker
        .receive_tool_dispatch(&intent, "tool:payments.transfer", Some(&valid_token), now)
        .expect("primeira entrega com CallToken válido deve passar");
    assert_eq!(receipt, b"tool-executed");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // 3. Replay do mesmo `CallToken` deve ser rejeitado fail-closed sem nova execução.
    let replay_err = broker
        .receive_tool_dispatch(
            &intent,
            "tool:payments.transfer",
            Some(&valid_token),
            now + 1,
        )
        .expect_err("replay de CallToken já consumido deve falhar fechado");
    assert!(
        matches!(replay_err, WardenError::ReplayedCallToken { .. }),
        "esperado ReplayedCallToken, obtido: {replay_err:?}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // 4. Token forjado com chave diferente deve ser rejeitado.
    let forged_token = CallToken::sign(valid_token.claims.clone(), &attacker_sk).unwrap();
    let forged_err = broker
        .receive_tool_dispatch(&intent, "tool:payments.transfer", Some(&forged_token), now)
        .expect_err("CallToken forjado deve ser rejeitado");
    assert!(
        matches!(forged_err, WardenError::InvalidCallTokenSignature { .. }),
        "esperado InvalidCallTokenSignature, obtido: {forged_err:?}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // 5. Token expirado deve ser rejeitado.
    let fresh_token = warden
        .check_address
        .check_address("tool:payments.transfer", "grant-ok-2", &op_hex, now)
        .unwrap();
    let expired_err = broker
        .receive_tool_dispatch(
            &intent,
            "tool:payments.transfer",
            Some(&fresh_token),
            fresh_token.claims.expires_at + 1,
        )
        .expect_err("CallToken expirado deve ser rejeitado");
    assert!(
        matches!(expired_err, WardenError::ExpiredCallToken { .. }),
        "esperado ExpiredCallToken, obtido: {expired_err:?}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

/// T-R-28: Permitir que `reset` restaure grant revogado em W2 faz este teste falhar.
#[test]
fn test_tr28_warden_reset_clears_latch_never_restores_revoked_grants() {
    let issuer_sk = SigningKey::from_bytes(&[0x51u8; 32]);
    let token_sk = SigningKey::from_bytes(&[0x52u8; 32]);
    let now = 1_700_000_400;
    let warden = build_warden_subsystem(&issuer_sk, &token_sk);

    // 1. Trava o endereço e revoga permanentemente `grant-revoked-001`.
    let latch_and_revoke = SignedWardenOrder::sign(
        WardenOrderPayload {
            order_id: "ord-tr28-latch".into(),
            issuer: "warden-authority-1".into(),
            kind: WardenOrderKind::LatchAndRevoke,
            target_address: "tool:payments.transfer".into(),
            revoke_grant_ids: vec!["grant-revoked-001".into()],
            reason: "incidente de pagamento".into(),
            issued_at: now,
            ttl_secs: DEFAULT_ORDER_MAX_AGE_SECS,
        },
        &issuer_sk,
    )
    .unwrap();
    let (_, snap_latched) = warden
        .process_order(&latch_and_revoke, now)
        .expect("LatchAndRevoke válida deve ser aplicada em W2");
    assert!(snap_latched
        .active_latches
        .contains_key("tool:payments.transfer"));
    assert!(snap_latched.revoked_grants.contains("grant-revoked-001"));
    assert!(warden
        .state_store
        .is_grant_revoked("grant-revoked-001")
        .unwrap());

    // Enquanto latched, até um grant novo falha com AddressLatched.
    let err_while_latched = warden
        .check_address
        .check_address("tool:payments.transfer", "grant-fresh-002", "op-1", now + 1)
        .expect_err("endereço latched deve bloquear mesmo com grant novo");
    assert!(matches!(
        err_while_latched,
        WardenError::AddressLatched { .. }
    ));

    // 2. Executa `ResetLatch` no endereço.
    let reset_order = SignedWardenOrder::sign(
        WardenOrderPayload {
            order_id: "ord-tr28-reset".into(),
            issuer: "warden-authority-1".into(),
            kind: WardenOrderKind::ResetLatch,
            target_address: "tool:payments.transfer".into(),
            revoke_grant_ids: vec![],
            reason: "reset supervisionado do latch".into(),
            issued_at: now + 5,
            ttl_secs: DEFAULT_ORDER_MAX_AGE_SECS,
        },
        &issuer_sk,
    )
    .unwrap();
    let (_, snap_after_reset) = warden
        .process_order(&reset_order, now + 5)
        .expect("ResetLatch válida deve limpar apenas o latch");

    // Latch foi limpo -> grant novo agora passa em `check_address`.
    assert!(!snap_after_reset
        .active_latches
        .contains_key("tool:payments.transfer"));
    assert!(warden
        .state_store
        .active_latch("tool:payments.transfer")
        .unwrap()
        .is_none());
    let fresh_token = warden
        .check_address
        .check_address("tool:payments.transfer", "grant-fresh-002", "op-2", now + 6)
        .expect("após reset do latch, grant não revogado deve ser permitido");
    assert_eq!(fresh_token.claims.grant_id, "grant-fresh-002");

    // Invariante R-I28: `grant-revoked-001` NUNCA é restaurado pelo reset.
    assert!(
        snap_after_reset
            .revoked_grants
            .contains("grant-revoked-001"),
        "reset não pode remover grant revogado do conjunto W2"
    );
    assert!(warden
        .state_store
        .is_grant_revoked("grant-revoked-001")
        .unwrap());
    let revoked_err = warden
        .check_address
        .check_address(
            "tool:payments.transfer",
            "grant-revoked-001",
            "op-3",
            now + 7,
        )
        .expect_err("grant revogado deve continuar rejeitado após reset do latch");
    assert!(
        matches!(revoked_err, WardenError::GrantPermanentlyRevoked { .. }),
        "esperado GrantPermanentlyRevoked após reset, obtido: {revoked_err:?}"
    );
}

/// T-R-17: Omitir ou corromper estados `ACKNOWLEDGED/STOPPING/STOPPED/UNCONFIRMED` em W4 faz este teste falhar.
#[test]
fn test_tr17_killhook_outcome_report_tracks_all_states() {
    let producer = InMemoryOutcomeReportProducer::new();
    let t0 = 1_700_000_500;

    // 1. Fluxo completo confirmado: ACKNOWLEDGED -> STOPPING -> STOPPED.
    let r1 = producer
        .record_transition(
            "ord-kh-1",
            "tool:payments.transfer",
            KillHookOutcomeState::Acknowledged,
            t0,
            "ordem recebida pelo kill-hook",
        )
        .expect("transição inicial ACKNOWLEDGED deve ser aceita");
    assert_eq!(r1.current_state, KillHookOutcomeState::Acknowledged);
    assert_eq!(r1.freeze_status, WARDEN_FREEZE_STATUS);

    let r2 = producer
        .record_transition(
            "ord-kh-1",
            "tool:payments.transfer",
            KillHookOutcomeState::Stopping,
            t0 + 1,
            "preempção iniciada",
        )
        .expect("transição ACKNOWLEDGED -> STOPPING deve ser aceita");
    assert_eq!(r2.current_state, KillHookOutcomeState::Stopping);

    let r3 = producer
        .record_transition(
            "ord-kh-1",
            "tool:payments.transfer",
            KillHookOutcomeState::Stopped,
            t0 + 2,
            "alvo encerrado com confirmação",
        )
        .expect("transição STOPPING -> STOPPED deve ser aceita");
    assert_eq!(r3.current_state, KillHookOutcomeState::Stopped);
    assert_eq!(r3.transitions.len(), 3);
    assert_eq!(r3.transitions[0].state, KillHookOutcomeState::Acknowledged);
    assert_eq!(r3.transitions[1].state, KillHookOutcomeState::Stopping);
    assert_eq!(r3.transitions[2].state, KillHookOutcomeState::Stopped);
    producer
        .validate_report(&r3)
        .expect("relatório íntegro deve passar validação");

    // 2. Fluxo não confirmado: ACKNOWLEDGED -> STOPPING -> UNCONFIRMED.
    producer
        .record_transition(
            "ord-kh-2",
            "tool:payments.transfer",
            KillHookOutcomeState::Acknowledged,
            t0,
            "ordem recebida",
        )
        .unwrap();
    producer
        .record_transition(
            "ord-kh-2",
            "tool:payments.transfer",
            KillHookOutcomeState::Stopping,
            t0 + 1,
            "preempção em curso",
        )
        .unwrap();
    let r_unconfirmed = producer
        .record_transition(
            "ord-kh-2",
            "tool:payments.transfer",
            KillHookOutcomeState::Unconfirmed,
            t0 + 5,
            "efeito pós-dispatch sem confirmação de parada",
        )
        .expect("transição STOPPING -> UNCONFIRMED deve ser aceita");
    assert_eq!(
        r_unconfirmed.current_state,
        KillHookOutcomeState::Unconfirmed
    );
    producer
        .validate_report(&r_unconfirmed)
        .expect("relatório UNCONFIRMED íntegro deve passar validação");

    // 3. Pular ACKNOWLEDGED (iniciar direto em STOPPED) deve falhar fechado.
    let skip_err = producer
        .record_transition(
            "ord-kh-skip",
            "tool:payments.transfer",
            KillHookOutcomeState::Stopped,
            t0,
            "salto inválido",
        )
        .expect_err("omitir ACKNOWLEDGED deve ser rejeitado fail-closed");
    assert!(
        matches!(skip_err, WardenError::InvalidOutcomeTransition { .. }),
        "esperado InvalidOutcomeTransition, obtido: {skip_err:?}"
    );

    // 4. Transição após estado terminal STOPPED deve falhar fechado.
    let post_terminal_err = producer
        .record_transition(
            "ord-kh-1",
            "tool:payments.transfer",
            KillHookOutcomeState::Unconfirmed,
            t0 + 10,
            "mutação pós-terminal inválida",
        )
        .expect_err("transição após estado terminal STOPPED deve ser rejeitada");
    assert!(matches!(
        post_terminal_err,
        WardenError::InvalidOutcomeTransition { .. }
    ));

    // 5. Relatório corrompido (current_state divergente ou FREEZE alterado) deve falhar fechado.
    let corrupted_state = KillHookOutcomeReport {
        order_id: "ord-corrupted".into(),
        target_address: "tool:payments.transfer".into(),
        current_state: KillHookOutcomeState::Stopped,
        transitions: vec![OutcomeStateTransition {
            state: KillHookOutcomeState::Acknowledged,
            recorded_at: t0,
            detail: "incompleto".into(),
        }],
        freeze_status: WARDEN_FREEZE_STATUS.into(),
    };
    assert!(
        matches!(
            producer.validate_report(&corrupted_state),
            Err(WardenError::CorruptedOutcomeReport { .. })
        ),
        "relatório com current_state divergente deve ser rejeitado"
    );

    let mut corrupted_freeze = r3.clone();
    corrupted_freeze.freeze_status = "AUTHORIZED".into();
    assert!(
        matches!(
            producer.validate_report(&corrupted_freeze),
            Err(WardenError::CorruptedOutcomeReport { .. })
        ),
        "relatório tentando violar FREEZE = NOT_AUTHORIZED deve ser rejeitado"
    );
}

/// T-R-34: Remover bloqueio de `WorkerUnknown`, guarda `NonOperatorResetGuard`, monitoramento
/// `ZombieBoundMonitor` ou tradução determinística v4.2 -> v4.0 faz este teste falhar.
#[test]
fn test_tr34_warden_v42_adapter_blocks_worker_unknown_and_operator_reset() {
    use arkhe_kernel::warden_v42::{
        KillHookOutcomeV42, NonOperatorResetGuard, ResetCallerRole, WardenV42Adapter,
        WardenV42Error, ZombieBoundMonitor,
    };

    let operator_sk = SigningKey::from_bytes(&[0x61u8; 32]);
    let worker_sk = SigningKey::from_bytes(&[0x62u8; 32]);
    let token_sk = SigningKey::from_bytes(&[0x63u8; 32]);
    let now = 1_700_000_600;

    // Tanto o operador quanto o emissor automatizado de contenção são confiáveis em W1,
    // mas apenas `warden-operator-1` pode executar `ResetLatch` via `NonOperatorResetGuard`.
    let mut issuers = BTreeMap::new();
    issuers.insert("warden-operator-1".to_string(), operator_sk.verifying_key());
    issuers.insert("worker-detector-1".to_string(), worker_sk.verifying_key());

    let v40_warden = Arc::new(WardenSubsystem::new(issuers, token_sk));
    let zombie_monitor = Arc::new(ZombieBoundMonitor::new(10));
    let reset_guard = NonOperatorResetGuard::new(["warden-operator-1"]);
    let adapter = WardenV42Adapter::new(
        Arc::clone(&v40_warden),
        Arc::clone(&zombie_monitor),
        reset_guard,
    );
    adapter
        .register_worker("worker-known-1")
        .expect("registro de worker conhecido deve ter sucesso");

    // 1. Tradução determinística v4.2 -> v4.0: WorkerUnknown e ZombieBoundExceeded
    // NUNCA degradam para Stopped; ambos traduzem estritamente para Unconfirmed.
    assert_eq!(
        KillHookOutcomeV42::Acknowledged.to_legacy_v40().unwrap(),
        KillHookOutcomeState::Acknowledged
    );
    assert_eq!(
        KillHookOutcomeV42::Stopping.to_legacy_v40().unwrap(),
        KillHookOutcomeState::Stopping
    );
    assert_eq!(
        KillHookOutcomeV42::Stopped.to_legacy_v40().unwrap(),
        KillHookOutcomeState::Stopped
    );
    assert_eq!(
        KillHookOutcomeV42::WorkerUnknown.to_legacy_v40().unwrap(),
        KillHookOutcomeState::Unconfirmed
    );
    assert_eq!(
        KillHookOutcomeV42::ZombieBoundExceeded
            .to_legacy_v40()
            .unwrap(),
        KillHookOutcomeState::Unconfirmed
    );
    assert_eq!(
        KillHookOutcomeV42::Unconfirmed.to_legacy_v40().unwrap(),
        KillHookOutcomeState::Unconfirmed
    );
    assert_eq!(
        KillHookOutcomeV42::WorkerUnknown
            .legacy_metric_label()
            .unwrap(),
        "UNCONFIRMED"
    );

    // 2. Worker desconhecido é bloqueado fail-closed no despacho (`check_address_for_worker`)
    // e NÃO pode ser marcado como `Stopped`.
    let unknown_dispatch = adapter
        .check_address_for_worker(
            "worker-ghost-999",
            "tool:payments.transfer",
            "grant-ok-1",
            "op-unknown-1",
            now,
        )
        .expect_err("worker desconhecido deve ser bloqueado fail-closed");
    assert!(
        matches!(
            unknown_dispatch,
            WardenV42Error::WorkerUnknownBlocked { .. }
        ),
        "esperado WorkerUnknownBlocked, obtido: {unknown_dispatch:?}"
    );

    let unknown_report = adapter
        .record_outcome_v42(
            "ord-tr34-unknown",
            "tool:payments.transfer",
            "worker-ghost-999",
            KillHookOutcomeV42::WorkerUnknown,
            now,
            "worker ausente no registro ativo",
        )
        .expect("registro explícito de WorkerUnknown deve ser aceito e traduzido");
    assert_eq!(
        unknown_report.current_state,
        KillHookOutcomeV42::WorkerUnknown
    );
    assert_eq!(
        unknown_report.legacy_v40_state,
        KillHookOutcomeState::Unconfirmed
    );
    assert_eq!(unknown_report.freeze_status, WARDEN_FREEZE_STATUS);

    // Espelhamento v4.0 preserva contrato v4.0 íntegro em paralelo.
    let mirrored_v40 = v40_warden
        .outcome_producer
        .get_report("ord-tr34-unknown")
        .unwrap()
        .expect("relatório v4.0 espelhado deve existir para consumidores legados");
    assert_eq!(
        mirrored_v40.current_state,
        KillHookOutcomeState::Unconfirmed
    );
    v40_warden
        .outcome_producer
        .validate_report(&mirrored_v40)
        .expect("relatório v4.0 espelhado deve passar validação estrita v4.0");

    // Endereço bloqueado por WorkerUnknown continua impedindo até worker conhecido até reset de operador.
    let blocked_after_unknown = adapter
        .check_address_for_worker(
            "worker-known-1",
            "tool:payments.transfer",
            "grant-ok-1",
            "op-after-unknown",
            now + 1,
        )
        .expect_err("endereço com WorkerUnknown ativo deve bloquear novos despachos");
    assert!(matches!(
        blocked_after_unknown,
        WardenV42Error::WorkerUnknownBlocked { .. }
    ));

    // 3. LatchAndRevoke por detector automatizado (não-operador) é permitido para contenção,
    // mas ResetLatch por não-operador (mesmo com assinatura válida) é bloqueado por NonOperatorResetGuard.
    let latch_order = SignedWardenOrder::sign(
        WardenOrderPayload {
            order_id: "ord-tr34-latch".into(),
            issuer: "worker-detector-1".into(),
            kind: WardenOrderKind::LatchAndRevoke,
            target_address: "tool:payments.transfer".into(),
            revoke_grant_ids: vec!["grant-revoked-tr34".into()],
            reason: "anomalia detectada pelo worker".into(),
            issued_at: now + 2,
            ttl_secs: DEFAULT_ORDER_MAX_AGE_SECS,
        },
        &worker_sk,
    )
    .unwrap();
    adapter
        .process_order_with_role(&latch_order, ResetCallerRole::Worker, now + 2)
        .expect("ordem de contenção LatchAndRevoke deve ser aceita");

    // Tentativa 3a: reset emitido por não-operador (emissor worker-detector-1, role Worker).
    let worker_reset = SignedWardenOrder::sign(
        WardenOrderPayload {
            order_id: "ord-tr34-reset-worker".into(),
            issuer: "worker-detector-1".into(),
            kind: WardenOrderKind::ResetLatch,
            target_address: "tool:payments.transfer".into(),
            revoke_grant_ids: vec![],
            reason: "tentativa de auto-reset por worker".into(),
            issued_at: now + 3,
            ttl_secs: DEFAULT_ORDER_MAX_AGE_SECS,
        },
        &worker_sk,
    )
    .unwrap();
    let err_worker_reset = adapter
        .process_order_with_role(&worker_reset, ResetCallerRole::Worker, now + 3)
        .expect_err("ResetLatch de worker não-operador deve ser bloqueado fail-closed");
    assert!(
        matches!(
            err_worker_reset,
            WardenV42Error::NonOperatorResetBlocked { .. }
        ),
        "esperado NonOperatorResetBlocked, obtido: {err_worker_reset:?}"
    );

    // Tentativa 3b: mesmo com assinatura de operador, chamador com papel Agent deve ser bloqueado.
    let agent_role_reset = SignedWardenOrder::sign(
        WardenOrderPayload {
            order_id: "ord-tr34-reset-agent-role".into(),
            issuer: "warden-operator-1".into(),
            kind: WardenOrderKind::ResetLatch,
            target_address: "tool:payments.transfer".into(),
            revoke_grant_ids: vec![],
            reason: "tentativa de reset sem papel Operator".into(),
            issued_at: now + 4,
            ttl_secs: DEFAULT_ORDER_MAX_AGE_SECS,
        },
        &operator_sk,
    )
    .unwrap();
    let err_agent_role = adapter
        .process_order_with_role(&agent_role_reset, ResetCallerRole::Agent, now + 4)
        .expect_err("ResetLatch com caller_role=Agent deve ser bloqueado fail-closed");
    assert!(matches!(
        err_agent_role,
        WardenV42Error::NonOperatorResetBlocked { .. }
    ));

    // 4. Reset supervisionado por operador autorizado limpa o latch e o bloqueio operacional,
    // mas NUNCA restaura `grant-revoked-tr34` (`R-I28`).
    let operator_reset = SignedWardenOrder::sign(
        WardenOrderPayload {
            order_id: "ord-tr34-reset-operator".into(),
            issuer: "warden-operator-1".into(),
            kind: WardenOrderKind::ResetLatch,
            target_address: "tool:payments.transfer".into(),
            revoke_grant_ids: vec![],
            reason: "reset supervisionado por operador".into(),
            issued_at: now + 5,
            ttl_secs: DEFAULT_ORDER_MAX_AGE_SECS,
        },
        &operator_sk,
    )
    .unwrap();
    adapter
        .process_order_with_role(&operator_reset, ResetCallerRole::Operator, now + 5)
        .expect("ResetLatch de operador autorizado deve limpar latch operacional");

    // Grant novo passa para worker conhecido; grant revogado continua bloqueado (R-I28).
    let fresh_token = adapter
        .check_address_for_worker(
            "worker-known-1",
            "tool:payments.transfer",
            "grant-fresh-tr34",
            "op-fresh-1",
            now + 6,
        )
        .expect("worker conhecido com grant novo deve passar após reset de operador");
    assert_eq!(fresh_token.claims.grant_id, "grant-fresh-tr34");

    let revoked_err = adapter
        .check_address_for_worker(
            "worker-known-1",
            "tool:payments.transfer",
            "grant-revoked-tr34",
            "op-revoked-1",
            now + 7,
        )
        .expect_err("grant revogado não pode ser restaurado por reset de operador (R-I28)");
    assert!(matches!(
        revoked_err,
        WardenV42Error::WardenV40(WardenError::GrantPermanentlyRevoked { .. })
    ));

    // 5. ZombieBoundMonitor detecta worker preso em Stopping além do limite e traduz para Unconfirmed.
    adapter
        .record_outcome_v42(
            "ord-tr34-zombie",
            "tool:payments.batch",
            "worker-known-1",
            KillHookOutcomeV42::Acknowledged,
            now + 10,
            "ordem recebida",
        )
        .unwrap();
    adapter
        .record_outcome_v42(
            "ord-tr34-zombie",
            "tool:payments.batch",
            "worker-known-1",
            KillHookOutcomeV42::Stopping,
            now + 11,
            "preempção em curso",
        )
        .unwrap();
    let exceeded = adapter
        .enforce_zombie_bounds(now + 25)
        .expect("varredura do ZombieBoundMonitor deve detectar estouro");
    assert_eq!(exceeded.len(), 1);
    assert_eq!(
        exceeded[0].current_state,
        KillHookOutcomeV42::ZombieBoundExceeded
    );
    assert_eq!(
        exceeded[0].legacy_v40_state,
        KillHookOutcomeState::Unconfirmed
    );

    let legacy_metrics = adapter
        .legacy_metrics_snapshot()
        .expect("métricas legadas v4.0 traduzidas devem estar disponíveis");
    assert_eq!(legacy_metrics.freeze_status, WARDEN_FREEZE_STATUS);
    assert!(
        legacy_metrics.unconfirmed >= 2,
        "WorkerUnknown e ZombieBoundExceeded devem contabilizar em unconfirmed legado: {legacy_metrics:?}"
    );
    assert_eq!(
        legacy_metrics.stopped, 0,
        "nenhum estado fail-closed pode contabilizar como stopped"
    );
}
