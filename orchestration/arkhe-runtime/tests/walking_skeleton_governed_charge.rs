//! Testes consumidores E2E e casos negativos do Walking Skeleton "Cobrar R$ 1,00"
//! (invariante `M-S22`) sobre `arkhe_runtime::governed_charge` e `arkhe_runtime::effect_ledger`.
#![allow(deprecated)]

use arkhe_runtime::effect_ledger::EffectLedgerState;
use arkhe_runtime::governed_charge::{
    BillingRevenueLedger, CandidateActCharge, ChargeFinalityReceiptV1H5,
    DeterministicChargeActionGate, FinalitySinkReceiptStatus, GovernedChargeError,
    GovernedChargePipeline, HandleUsageMode, PaymentRail, PspFinalitySink, RailContingencyEvent,
    SingleUseChargeHandle, SingleUseHandleState, CANONICAL_REENTRY_GATE,
    CANONICAL_RING6_REENTRY_PATH, CHARGE_RECEIPT_V1_H5_SCHEMA, INVARIANT_M_S22,
    PIX_AUTOMATICO_RECONCILIATION_CUTOFF_HOUR_BRT, STRIPE_IDEMPOTENCY_WINDOW_SECS,
    WALKING_SKELETON_AMOUNT_MINOR_BRL,
};
use std::sync::atomic::{AtomicUsize, Ordering};

struct TestPspFinalitySink {
    status: FinalitySinkReceiptStatus,
    calls: AtomicUsize,
}

impl TestPspFinalitySink {
    fn new(status: FinalitySinkReceiptStatus) -> Self {
        Self {
            status,
            calls: AtomicUsize::new(0),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl PspFinalitySink for TestPspFinalitySink {
    fn execute_charge(
        &self,
        candidate: &CandidateActCharge,
        handle: &SingleUseChargeHandle,
        now_unix: i64,
    ) -> Result<ChargeFinalityReceiptV1H5, GovernedChargeError> {
        let seq = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        let (provider, tx_id) = match candidate.rail {
            PaymentRail::Card => ("stripe", format!("pi_ws_m_s22_{seq:04}")),
            PaymentRail::PixAutomatico => (
                "pix-automatico-bcb",
                format!("E000000002026122321000000000{seq:04}"),
            ),
        };
        ChargeFinalityReceiptV1H5::build(
            candidate,
            handle,
            format!("rcpt_v1h5_{seq:04}"),
            provider,
            tx_id,
            self.status,
            now_unix,
        )
    }
}

fn candidate_cobrar_1_real(
    act_id: &str,
    tenant_id: &str,
    rail: PaymentRail,
    now_unix: i64,
) -> CandidateActCharge {
    CandidateActCharge::new(
        act_id,
        tenant_id,
        format!("sub_{tenant_id}"),
        "starter",
        WALKING_SKELETON_AMOUNT_MINOR_BRL,
        "BRL",
        rail,
        1,
        1,
        now_unix,
    )
    .expect("CandidateActCharge de R$ 1,00 deve ser válido")
}

#[test]
fn test_walking_skeleton_cobrar_1_real_e2e() {
    let now = 1_798_000_000i64;
    let gate = DeterministicChargeActionGate::new(1, 1, 10_000);
    let psp = TestPspFinalitySink::new(FinalitySinkReceiptStatus::Confirmed);
    let mut pipeline = GovernedChargePipeline::new(gate, psp);

    // 1. Candidate Act "Cobrar R$ 1,00" (100 centavos BRL) aprovado pelo ActionGate.
    let candidate = candidate_cobrar_1_real(
        "act_cobrar_1_real_01",
        "tenant_alpha",
        PaymentRail::Card,
        now,
    );
    let handle = pipeline
        .issue_single_use_handle(&candidate, now, STRIPE_IDEMPOTENCY_WINDOW_SECS)
        .expect("ActionGate deve aprovar CandidateActCharge e emitir handle SINGLE_USE");

    assert_eq!(handle.usage_mode, HandleUsageMode::SingleUse);
    assert_eq!(handle.state, SingleUseHandleState::Issued);
    assert_eq!(handle.intent_digest_hex, candidate.intent_digest_hex);
    assert_eq!(
        handle.expires_at_unix - handle.issued_at_unix,
        STRIPE_IDEMPOTENCY_WINDOW_SECS
    );
    assert_eq!(
        pipeline.finality_sink().call_count(),
        0,
        "PSP não pode ser tocado antes da execução do handle"
    );

    // 2. Execução no Finality Sink (PSP) com consumo SINGLE_USE e recibo V1/H5 obrigatório.
    let outcome = pipeline
        .execute_with_handle(candidate.clone(), handle.clone(), now + 5)
        .expect("execução governada de R$ 1,00 deve confirmar com recibo V1/H5");

    assert_eq!(pipeline.finality_sink().call_count(), 1);
    assert_eq!(outcome.handle.state, SingleUseHandleState::Consumed);
    assert_eq!(outcome.receipt.schema_version, CHARGE_RECEIPT_V1_H5_SCHEMA);
    assert_eq!(outcome.receipt.invariant_id, INVARIANT_M_S22);
    assert_eq!(
        outcome.receipt.amount_minor,
        WALKING_SKELETON_AMOUNT_MINOR_BRL
    );
    assert_eq!(outcome.receipt.currency, "BRL");
    assert_eq!(outcome.receipt.status, FinalitySinkReceiptStatus::Confirmed);
    assert!(outcome.receipt.verify_integrity().is_ok());

    // 3. Effect Ledger transita estritamente Prepare -> Execute -> Commit com digest V1/H5.
    assert_eq!(outcome.effect_ledger_state, EffectLedgerState::Commit);
    assert_eq!(outcome.ledger_transitions.len(), 2);
    assert_eq!(
        outcome.ledger_transitions[0].from_state,
        EffectLedgerState::Prepare
    );
    assert_eq!(
        outcome.ledger_transitions[0].to_state,
        EffectLedgerState::Execute
    );
    assert_eq!(
        outcome.ledger_transitions[1].from_state,
        EffectLedgerState::Execute
    );
    assert_eq!(
        outcome.ledger_transitions[1].to_state,
        EffectLedgerState::Commit
    );
    assert_eq!(
        outcome.ledger_transitions[1].receipt_digest.as_deref(),
        Some(outcome.receipt.receipt_digest_hex.as_str())
    );

    // 4. MRR e assinatura ativa persistidos apenas após recibo V1/H5 confirmado.
    let sub = outcome
        .subscription_state
        .expect("assinatura ativa deve persistir após recibo V1/H5 confirmado");
    assert!(sub.active);
    assert_eq!(sub.mrr_minor_brl, WALKING_SKELETON_AMOUNT_MINOR_BRL);
    assert_eq!(sub.confirmed_receipt_id, outcome.receipt.receipt_id);
    assert_eq!(
        pipeline.revenue_ledger().total_confirmed_mrr_minor_brl(),
        WALKING_SKELETON_AMOUNT_MINOR_BRL
    );

    // 5. Replay do mesmo handle SINGLE_USE é bloqueado em modo fail-closed sem tocar o PSP.
    let replay_err = pipeline
        .execute_with_handle(candidate.clone(), handle, now + 10)
        .expect_err("replay de handle SINGLE_USE deve falhar fechado");
    assert!(matches!(
        replay_err,
        GovernedChargeError::SingleUseHandleAlreadyConsumed(_)
    ));
    assert_eq!(pipeline.finality_sink().call_count(), 1);

    // 6. Janela de 24h do Stripe: TTL acima de 24h ou handle expirado são bloqueados fail-closed.
    let candidate_ttl = candidate_cobrar_1_real(
        "act_cobrar_1_real_02",
        "tenant_beta",
        PaymentRail::Card,
        now,
    );
    let ttl_err = pipeline
        .issue_single_use_handle(&candidate_ttl, now, STRIPE_IDEMPOTENCY_WINDOW_SECS + 1)
        .expect_err("TTL acima de 24h do Stripe deve ser bloqueado");
    assert!(matches!(
        ttl_err,
        GovernedChargeError::InvalidOrExpiredHandle(_)
    ));

    let valid_handle_2 = pipeline
        .issue_single_use_handle(&candidate_ttl, now, STRIPE_IDEMPOTENCY_WINDOW_SECS)
        .expect("handle de 24h deve ser emitido");
    let expired_err = pipeline
        .execute_with_handle(
            candidate_ttl,
            valid_handle_2,
            now + STRIPE_IDEMPOTENCY_WINDOW_SECS,
        )
        .expect_err("execução após janela de 24h do Stripe deve falhar fechado");
    assert!(matches!(
        expired_err,
        GovernedChargeError::InvalidOrExpiredHandle(_)
    ));
    assert_eq!(pipeline.finality_sink().call_count(), 1);
}

#[test]
fn test_rejects_phantom_mrr_without_v1_h5_receipt() {
    let now = 1_798_000_000i64;

    // Caso 1: ActionGate rejeita (ex.: epoch divergente) -> PSP nunca é tocado e MRR == 0.
    let gate_mismatch = DeterministicChargeActionGate::new(2, 1, 10_000);
    let psp_confirmed = TestPspFinalitySink::new(FinalitySinkReceiptStatus::Confirmed);
    let mut pipeline_blocked = GovernedChargePipeline::new(gate_mismatch, psp_confirmed);
    let candidate =
        candidate_cobrar_1_real("act_phantom_01", "tenant_phantom", PaymentRail::Card, now);

    let gate_err = pipeline_blocked
        .execute_charge(candidate.clone(), now, 3_600)
        .expect_err("ActionGate deve bloquear cobrança com epoch divergente");
    assert!(matches!(
        gate_err,
        GovernedChargeError::ActionGateRejected(_)
    ));
    assert_eq!(
        pipeline_blocked.finality_sink().call_count(),
        0,
        "PSP não pode ser acionado quando ActionGate rejeita"
    );
    assert_eq!(
        pipeline_blocked
            .revenue_ledger()
            .total_confirmed_mrr_minor_brl(),
        0
    );
    assert!(pipeline_blocked
        .revenue_ledger()
        .active_subscription("tenant_phantom")
        .is_none());

    // Caso 2: PSP retorna PendingReconciliation (sem confirmação V1/H5) -> EffectLedger fica em
    // RECONCILIATION_REQUIRED e nenhuma receita/assinatura ativa é persistida.
    let gate_ok = DeterministicChargeActionGate::new(1, 1, 10_000);
    let psp_pending = TestPspFinalitySink::new(FinalitySinkReceiptStatus::PendingReconciliation);
    let mut pipeline_pending = GovernedChargePipeline::new(gate_ok, psp_pending);
    let pending_outcome = pipeline_pending
        .execute_charge(candidate.clone(), now, 3_600)
        .expect("execução pendente deve registrar RECONCILIATION_REQUIRED sem MRR");

    assert_eq!(
        pending_outcome.effect_ledger_state,
        EffectLedgerState::ReconciliationRequired
    );
    assert!(pending_outcome.subscription_state.is_none());
    assert_eq!(
        pipeline_pending
            .revenue_ledger()
            .total_confirmed_mrr_minor_brl(),
        0
    );
    assert!(pipeline_pending
        .revenue_ledger()
        .active_subscription("tenant_phantom")
        .is_none());

    // Caso 3: Tentativa direta no BillingRevenueLedger sem recibo (None), com recibo não confirmado,
    // em estado Execute (não Commit) ou com recibo V1/H5 adulterado é rejeitada fail-closed.
    let mut ledger = BillingRevenueLedger::new();

    let err_none = ledger
        .activate_from_confirmed_receipt(&candidate, None, EffectLedgerState::Commit)
        .expect_err("ativação sem recibo V1/H5 deve falhar fechado");
    assert!(matches!(
        err_none,
        GovernedChargeError::PhantomRevenueBlocked(_)
    ));

    let err_pending_status = ledger
        .activate_from_confirmed_receipt(
            &candidate,
            Some(&pending_outcome.receipt),
            EffectLedgerState::Commit,
        )
        .expect_err("recibo PendingReconciliation não pode ativar MRR");
    assert!(matches!(
        err_pending_status,
        GovernedChargeError::PhantomRevenueBlocked(_)
    ));

    let confirmed_receipt = ChargeFinalityReceiptV1H5::build(
        &candidate,
        &pending_outcome.handle,
        "rcpt_direct_01",
        "stripe",
        "pi_direct_01",
        FinalitySinkReceiptStatus::Confirmed,
        now,
    )
    .expect("recibo confirmado sintético válido");

    let err_wrong_state = ledger
        .activate_from_confirmed_receipt(
            &candidate,
            Some(&confirmed_receipt),
            EffectLedgerState::Execute,
        )
        .expect_err("estado Execute (sem Commit) não pode ativar MRR");
    assert!(matches!(
        err_wrong_state,
        GovernedChargeError::PhantomRevenueBlocked(_)
    ));

    let mut tampered = confirmed_receipt;
    tampered.v1_log_digest_hex = "00".repeat(32);
    let err_tampered = ledger
        .activate_from_confirmed_receipt(&candidate, Some(&tampered), EffectLedgerState::Commit)
        .expect_err("recibo V1/H5 adulterado deve falhar fechado");
    assert!(matches!(
        err_tampered,
        GovernedChargeError::InvalidV1H5Receipt(_)
    ));

    assert_eq!(ledger.total_confirmed_mrr_minor_brl(), 0);
    assert!(ledger.active_subscription("tenant_phantom").is_none());
}

#[test]
fn test_pix_med_and_card_chargeback_reenter_g0() {
    let now = 1_798_000_000i64;
    let gate = DeterministicChargeActionGate::new(1, 1, 10_000);
    let psp = TestPspFinalitySink::new(FinalitySinkReceiptStatus::Confirmed);
    let mut pipeline = GovernedChargePipeline::new(gate, psp);

    // 1. Executa cobrança de R$ 1,00 no trilho Cartão e outra no trilho Pix Automático.
    let card_candidate =
        candidate_cobrar_1_real("act_card_1_real", "tenant_card", PaymentRail::Card, now);
    let card_outcome = pipeline
        .execute_charge(card_candidate, now, 3_600)
        .expect("cobrança Cartão R$ 1,00 deve confirmar");

    let pix_candidate = candidate_cobrar_1_real(
        "act_pix_1_real",
        "tenant_pix",
        PaymentRail::PixAutomatico,
        now,
    );
    let pix_outcome = pipeline
        .execute_charge(pix_candidate, now, 3_600)
        .expect("cobrança Pix Automático R$ 1,00 deve confirmar");

    assert_eq!(
        pix_outcome.receipt.reconciliation_cutoff_hour_brt,
        Some(PIX_AUTOMATICO_RECONCILIATION_CUTOFF_HOUR_BRT)
    );
    assert_eq!(
        pipeline.revenue_ledger().total_confirmed_mrr_minor_brl(),
        2 * WALKING_SKELETON_AMOUNT_MINOR_BRL
    );

    // 2. Cartão: MED 2.0 é rejeitado (incompatível com cartão), enquanto CardChargeback
    // reentra em G0 via Ring 6 e suspende/estorna o MRR do tenant de cartão.
    let wrong_med_on_card = pipeline
        .handle_contingency(
            RailContingencyEvent::PixMed20 {
                med_protocol_id: "med_wrong_01".into(),
                operation_id: card_outcome.operation_id.clone(),
                end_to_end_id: card_outcome.receipt.psp_transaction_id.clone(),
                infraction_reason: "incompatível com cartão".into(),
                disputed_amount_minor: WALKING_SKELETON_AMOUNT_MINOR_BRL,
                reported_at_unix: now + 60,
                reconciliation_hour_brt: 22,
            },
            now + 60,
        )
        .expect_err("MED 2.0 deve ser rejeitado em cobrança de Cartão");
    assert!(matches!(
        wrong_med_on_card,
        GovernedChargeError::UnsupportedRailContingency(_)
    ));

    let card_ticket = pipeline
        .handle_contingency(
            RailContingencyEvent::CardChargeback {
                chargeback_id: "dp_stripe_001".into(),
                operation_id: card_outcome.operation_id.clone(),
                psp_transaction_id: card_outcome.receipt.psp_transaction_id.clone(),
                reason_code: "fraudulent".into(),
                disputed_amount_minor: WALKING_SKELETON_AMOUNT_MINOR_BRL,
                reported_at_unix: now + 120,
            },
            now + 120,
        )
        .expect("CardChargeback deve reentrar em G0 via Ring 6");

    assert_eq!(card_ticket.rail, PaymentRail::Card);
    assert_eq!(card_ticket.contingency_kind, "CARD_CHARGEBACK");
    assert_eq!(
        card_ticket.canonical_ring6_path,
        CANONICAL_RING6_REENTRY_PATH
    );
    assert_eq!(card_ticket.reentry_gate, CANONICAL_REENTRY_GATE);
    assert_eq!(
        card_ticket.mrr_reversed_minor_brl,
        WALKING_SKELETON_AMOUNT_MINOR_BRL
    );
    assert!(card_ticket.subscription_suspended);
    assert!(pipeline
        .revenue_ledger()
        .active_subscription("tenant_card")
        .is_none());

    // 3. Pix Automático: chargeback é rejeitado fail-closed ("sem chargeback").
    let chargeback_on_pix = pipeline
        .handle_contingency(
            RailContingencyEvent::CardChargeback {
                chargeback_id: "dp_invalid_pix".into(),
                operation_id: pix_outcome.operation_id.clone(),
                psp_transaction_id: pix_outcome.receipt.psp_transaction_id.clone(),
                reason_code: "fraudulent".into(),
                disputed_amount_minor: WALKING_SKELETON_AMOUNT_MINOR_BRL,
                reported_at_unix: now + 180,
            },
            now + 180,
        )
        .expect_err("Pix Automático não possui chargeback");
    assert!(matches!(
        chargeback_on_pix,
        GovernedChargeError::UnsupportedRailContingency(_)
    ));

    // 4. Pix Automático (MED 2.0): conciliação ANTES das 21h BRT (ex.: 18h e 20h) é bloqueada.
    for early_hour in [18u8, 20u8] {
        let early_err = pipeline
            .handle_contingency(
                RailContingencyEvent::PixMed20 {
                    med_protocol_id: format!("med20_early_{early_hour}"),
                    operation_id: pix_outcome.operation_id.clone(),
                    end_to_end_id: pix_outcome.receipt.psp_transaction_id.clone(),
                    infraction_reason: "fraude_operacional".into(),
                    disputed_amount_minor: WALKING_SKELETON_AMOUNT_MINOR_BRL,
                    reported_at_unix: now + 240,
                    reconciliation_hour_brt: early_hour,
                },
                now + 240,
            )
            .expect_err("conciliação MED 2.0 antes das 21h BRT deve falhar fechado");
        assert_eq!(
            early_err,
            GovernedChargeError::PixReconciliationWindowNotOpen {
                hour_brt: early_hour,
                required_cutoff_hour_brt: PIX_AUTOMATICO_RECONCILIATION_CUTOFF_HOUR_BRT,
            }
        );
    }
    // Enquanto a janela pós-21h não abre, o MRR do Pix não foi estornado prematuramente.
    assert_eq!(
        pipeline.revenue_ledger().total_confirmed_mrr_minor_brl(),
        WALKING_SKELETON_AMOUNT_MINOR_BRL
    );

    // 5. Pix Automático (MED 2.0) APÓS 21h BRT (22h): conclui Ring 6 e reentra em G0.
    let pix_ticket = pipeline
        .handle_contingency(
            RailContingencyEvent::PixMed20 {
                med_protocol_id: "med20_bcb_001".into(),
                operation_id: pix_outcome.operation_id.clone(),
                end_to_end_id: pix_outcome.receipt.psp_transaction_id.clone(),
                infraction_reason: "fraude_operacional".into(),
                disputed_amount_minor: WALKING_SKELETON_AMOUNT_MINOR_BRL,
                reported_at_unix: now + 300,
                reconciliation_hour_brt: 22,
            },
            now + 300,
        )
        .expect("PixMed20 após 21h BRT deve concluir Ring 6 e reentrar em G0");

    assert_eq!(pix_ticket.rail, PaymentRail::PixAutomatico);
    assert_eq!(pix_ticket.contingency_kind, "PIX_MED_2_0");
    assert_eq!(
        pix_ticket.canonical_ring6_path,
        CANONICAL_RING6_REENTRY_PATH
    );
    assert_eq!(pix_ticket.reentry_gate, CANONICAL_REENTRY_GATE);
    assert!(pix_ticket.reconciliation_after_21h_brt);
    assert_eq!(
        pix_ticket.mrr_reversed_minor_brl,
        WALKING_SKELETON_AMOUNT_MINOR_BRL
    );
    assert!(pix_ticket.subscription_suspended);
    assert!(pipeline
        .revenue_ledger()
        .active_subscription("tenant_pix")
        .is_none());
    assert_eq!(pipeline.revenue_ledger().total_confirmed_mrr_minor_brl(), 0);
}
