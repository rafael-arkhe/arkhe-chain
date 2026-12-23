//! Testes consumidores fail-closed da conciliação financeira Ring 6 e máquina de estados
//! de dunning (`M-S22` a `M-S25`).

use arkhe_platform::{
    CandidateActDecision, ChurnReason, ChurnSplitSummary, DunningState, GateReentryTarget,
    MultiSinkSplitPolicy, PixReconciliationEvent, PixReconciliationOutcome, Ring6Error,
    Ring6Reconciler, SinkAllocation, StripeRetryDecision,
};
use chrono::{Duration, TimeZone, Utc};

#[test]
fn test_stripe_dunning_past_24h_requires_new_gate_decision() {
    let mut reconciler = Ring6Reconciler::new(MultiSinkSplitPolicy::default());
    let t0 = Utc.with_ymd_and_hms(2026, 12, 23, 10, 0, 0).unwrap();

    // Tentativa inicial vinculada a um Candidate Act aprovado e chave SINGLE_USE.
    let initial_decision = CandidateActDecision {
        act_id: "act-stripe-001".to_string(),
        gate_approved: true,
        single_use_key: "su-key-001".to_string(),
        issued_at: t0,
    };
    let record = reconciler
        .register_stripe_attempt("tenant-acme", "in_001", initial_decision, t0)
        .expect("tentativa inicial Stripe deve ser registrada");
    assert_eq!(record.attempt_count, 1);

    // 1. Retry DENTRO da janela de 24h (exatamente em 23h59m59s) reutiliza a mesma chave SINGLE_USE.
    let within_24h = t0 + Duration::hours(23) + Duration::minutes(59) + Duration::seconds(59);
    let reuse = reconciler
        .evaluate_stripe_retry("in_001", "su-key-001", within_24h, None)
        .expect("retry dentro de 24h deve reutilizar chave SINGLE_USE");
    assert_eq!(
        reuse,
        StripeRetryDecision::ReuseExistingKey {
            single_use_key: "su-key-001".to_string(),
            act_id: "act-stripe-001".to_string(),
            attempt_number: 2,
        }
    );

    // 2. Retry dentro de 24h com chave diferente é rejeitado para impedir cobrança duplicada.
    let mismatch = reconciler.evaluate_stripe_retry("in_001", "su-key-wrong", within_24h, None);
    assert!(
        matches!(mismatch, Err(Ring6Error::SingleUseKeyMismatch { .. })),
        "chave divergente dentro de 24h deve falhar, obtido: {mismatch:?}"
    );

    // 3. Retry APÓS 24h (24h + 1s) tentando replay com a chave expirada é bloqueado (fail-closed).
    let past_24h = t0 + Duration::hours(24) + Duration::seconds(1);
    let replay_blocked = reconciler.evaluate_stripe_retry("in_001", "su-key-001", past_24h, None);
    assert!(
        matches!(
            replay_blocked,
            Err(Ring6Error::ExpiredSingleUseKeyReplayBlocked { .. })
        ),
        "replay com chave expirada após 24h deve ser bloqueado, obtido: {replay_blocked:?}"
    );

    // 4. Retry após 24h com chave nova, mas SEM nova decisão de gate (Candidate Act), é rejeitado.
    let missing_gate = reconciler.evaluate_stripe_retry("in_001", "su-key-002", past_24h, None);
    assert!(
        matches!(
            missing_gate,
            Err(Ring6Error::NewGateDecisionRequired { .. })
        ),
        "retry após 24h sem Candidate Act deve falhar, obtido: {missing_gate:?}"
    );

    // 5. Retry após 24h com Candidate Act não aprovado ou reutilizando act_id antigo é rejeitado.
    let unapproved = reconciler.evaluate_stripe_retry(
        "in_001",
        "su-key-002",
        past_24h,
        Some(CandidateActDecision {
            act_id: "act-stripe-002".to_string(),
            gate_approved: false,
            single_use_key: "su-key-002".to_string(),
            issued_at: past_24h,
        }),
    );
    assert!(
        matches!(unapproved, Err(Ring6Error::GateDecisionNotApproved { .. })),
        "Candidate Act não aprovado deve falhar, obtido: {unapproved:?}"
    );

    let reused_act = reconciler.evaluate_stripe_retry(
        "in_001",
        "su-key-002",
        past_24h,
        Some(CandidateActDecision {
            act_id: "act-stripe-001".to_string(),
            gate_approved: true,
            single_use_key: "su-key-002".to_string(),
            issued_at: past_24h,
        }),
    );
    assert!(
        matches!(reused_act, Err(Ring6Error::GateDecisionReused { .. })),
        "reuso do act_id anterior após 24h deve falhar, obtido: {reused_act:?}"
    );

    // 6. Retry após 24h com NOVA chave SINGLE_USE e NOVA decisão de gate aprovada é autorizado.
    let authorized = reconciler
        .evaluate_stripe_retry(
            "in_001",
            "su-key-002",
            past_24h,
            Some(CandidateActDecision {
                act_id: "act-stripe-002".to_string(),
                gate_approved: true,
                single_use_key: "su-key-002".to_string(),
                issued_at: past_24h,
            }),
        )
        .expect("retry após 24h com nova chave e novo Candidate Act deve ser autorizado");
    assert_eq!(
        authorized,
        StripeRetryDecision::AuthorizedWithNewKey {
            single_use_key: "su-key-002".to_string(),
            act_id: "act-stripe-002".to_string(),
            superseded_key: "su-key-001".to_string(),
            attempt_number: 3,
        }
    );

    // 7. Mesmo após autorização de nova chave, tentar reaproveitar a chave expirada continua bloqueado.
    let late_replay = reconciler.evaluate_stripe_retry(
        "in_001",
        "su-key-001",
        past_24h + Duration::hours(25),
        Some(CandidateActDecision {
            act_id: "act-stripe-003".to_string(),
            gate_approved: true,
            single_use_key: "su-key-001".to_string(),
            issued_at: past_24h + Duration::hours(25),
        }),
    );
    assert!(
        matches!(
            late_replay,
            Err(Ring6Error::ExpiredSingleUseKeyReplayBlocked { .. })
        ),
        "chave expirada nunca pode voltar a ser aceita, obtido: {late_replay:?}"
    );
}

#[test]
fn test_pix_reconciliation_waits_after_21h_and_routes_med_to_g0() {
    let mut reconciler = Ring6Reconciler::new(MultiSinkSplitPolicy::default());

    // 20:59:59 BRT == 23:59:59 UTC (antes do corte de 21h BRT)
    let before_21h_brt = Utc.with_ymd_and_hms(2026, 12, 23, 23, 59, 59).unwrap();
    // 21:00:00 BRT == 00:00:00 UTC do dia seguinte (exatamente no corte -> ainda aguarda)
    let exact_21h_brt = Utc.with_ymd_and_hms(2026, 12, 24, 0, 0, 0).unwrap();
    // 21:00:01 BRT == 00:00:01 UTC do dia seguinte (após 21h BRT -> liberado)
    let after_21h_brt = Utc.with_ymd_and_hms(2026, 12, 24, 0, 0, 1).unwrap();

    assert!(!Ring6Reconciler::is_after_pix_21h_cutoff(before_21h_brt));
    assert!(!Ring6Reconciler::is_after_pix_21h_cutoff(exact_21h_brt));
    assert!(Ring6Reconciler::is_after_pix_21h_cutoff(after_21h_brt));

    let settlement_event = PixReconciliationEvent::AutomaticoSettlement {
        reconciliation_id: "pix-auto-001".to_string(),
        tenant_id: "tenant-pix".to_string(),
        end_to_end_id: "E12345678202612232059abcdef12345".to_string(),
        amount_minor: 19_900,
        settled: true,
    };

    // 1. Antes das 21h BRT: conciliação automática é adiada e mantém pendência aberta no Ring 6.
    let deferred = reconciler
        .process_pix_event(settlement_event.clone(), before_21h_brt)
        .expect("evento Pix antes de 21h deve ser adiado sem erro");
    assert_eq!(
        deferred,
        PixReconciliationOutcome::DeferredUntilAfter21h {
            reconciliation_id: "pix-auto-001".to_string(),
            evaluated_at: before_21h_brt,
        }
    );
    assert!(reconciler.has_pending_reconciliation("tenant-pix"));

    // 2. Exatamente às 21h00 BRT: ainda aguarda (somente após 21h).
    let deferred_exact = reconciler
        .process_pix_event(settlement_event.clone(), exact_21h_brt)
        .expect("evento Pix exatamente às 21h00 deve aguardar");
    assert!(matches!(
        deferred_exact,
        PixReconciliationOutcome::DeferredUntilAfter21h { .. }
    ));

    // 3. Após 21h BRT: conciliação automática executa e fecha a pendência Ring 6.
    let reconciled = reconciler
        .process_pix_event(settlement_event, after_21h_brt)
        .expect("evento Pix após 21h BRT deve conciliar");
    assert_eq!(
        reconciled,
        PixReconciliationOutcome::Reconciled {
            reconciliation_id: "pix-auto-001".to_string(),
            end_to_end_id: "E12345678202612232059abcdef12345".to_string(),
            amount_minor: 19_900,
            reconciled_at: after_21h_brt,
        }
    );
    assert!(!reconciler.has_pending_reconciliation("tenant-pix"));

    // 4. Evento MED 2.0 (sem chargeback) reentra em G0 e bloqueia dunning até resolução.
    let med_event = PixReconciliationEvent::Med2Return {
        reconciliation_id: "med-2026-0099".to_string(),
        tenant_id: "tenant-pix".to_string(),
        end_to_end_id: "E12345678202612232059abcdef12345".to_string(),
        med_protocol_id: "MED2-BCB-0099".to_string(),
        amount_minor: 19_900,
        reason: "suspeita_fraude_med_v2".to_string(),
    };
    let med_outcome = reconciler
        .process_pix_event(med_event, after_21h_brt + Duration::minutes(5))
        .expect("evento MED 2.0 deve rotear para G0");
    assert_eq!(
        med_outcome,
        PixReconciliationOutcome::RoutedToG0 {
            reconciliation_id: "med-2026-0099".to_string(),
            med_protocol_id: "MED2-BCB-0099".to_string(),
            end_to_end_id: "E12345678202612232059abcdef12345".to_string(),
            target_gate: GateReentryTarget::G0,
            is_chargeback: false,
            routed_at: after_21h_brt + Duration::minutes(5),
        }
    );
    assert!(reconciler.has_pending_reconciliation("tenant-pix"));
    assert_eq!(
        reconciler.dunning_state("tenant-pix"),
        DunningState::BlockedPendingRing6 {
            pending_reconciliation_ids: vec!["med-2026-0099".to_string()],
        }
    );
}

#[test]
fn test_dunning_blocked_until_ring6_reconciled() {
    let mut reconciler = Ring6Reconciler::new(MultiSinkSplitPolicy::default());
    let t0 = Utc.with_ymd_and_hms(2026, 12, 23, 18, 0, 0).unwrap();

    // 1. Pendência não reconciliada no Ring 6 bloqueia dunning e churn involuntário.
    reconciler
        .register_pending_reconciliation("tenant-involuntary", "r6-pending-01")
        .expect("registro de pendência Ring 6 deve suceder");
    assert_eq!(
        reconciler.dunning_state("tenant-involuntary"),
        DunningState::BlockedPendingRing6 {
            pending_reconciliation_ids: vec!["r6-pending-01".to_string()],
        }
    );

    let blocked_advance = reconciler.advance_dunning("tenant-involuntary", t0);
    assert!(
        matches!(
            blocked_advance,
            Err(Ring6Error::DunningBlockedByPendingReconciliation { .. })
        ),
        "dunning deve permanecer bloqueado com pendência Ring 6, obtido: {blocked_advance:?}"
    );

    let blocked_churn = reconciler.finalize_involuntary_churn("tenant-involuntary", t0);
    assert!(
        matches!(
            blocked_churn,
            Err(Ring6Error::DunningBlockedByPendingReconciliation { .. })
        ),
        "churn involuntário deve permanecer bloqueado com pendência Ring 6, obtido: {blocked_churn:?}"
    );

    // 2. Após reconciliação no Ring 6, o dunning é liberado e evolui até churn involuntário.
    let resolved = reconciler
        .resolve_pending_reconciliation("tenant-involuntary", "r6-pending-01")
        .expect("resolução de pendência Ring 6 deve suceder");
    assert!(resolved);
    assert_eq!(
        reconciler.dunning_state("tenant-involuntary"),
        DunningState::Active
    );

    let s1 = reconciler
        .advance_dunning("tenant-involuntary", t0 + Duration::hours(1))
        .expect("dunning deve avançar após reconciliação Ring 6");
    assert_eq!(
        s1,
        DunningState::InProgress {
            attempt: 1,
            last_failure_at: t0 + Duration::hours(1),
        }
    );

    let grace = reconciler
        .enter_grace_period("tenant-involuntary", t0 + Duration::days(3))
        .expect("transição para período de carência deve suceder");
    assert_eq!(
        grace,
        DunningState::GracePeriod {
            expires_at: t0 + Duration::days(3),
        }
    );

    let involuntary = reconciler
        .finalize_involuntary_churn("tenant-involuntary", t0 + Duration::days(4))
        .expect("churn involuntário após dunning deve suceder");
    assert_eq!(
        involuntary,
        DunningState::Churned {
            reason: ChurnReason::Involuntary,
            churned_at: t0 + Duration::days(4),
        }
    );

    // 3. Separação explícita entre churn voluntário e involuntário.
    let voluntary = reconciler
        .record_voluntary_churn("tenant-voluntary", t0 + Duration::hours(2))
        .expect("churn voluntário explícito deve suceder");
    assert_eq!(
        voluntary,
        DunningState::Churned {
            reason: ChurnReason::Voluntary,
            churned_at: t0 + Duration::hours(2),
        }
    );

    assert_eq!(
        reconciler.churn_split_summary(),
        ChurnSplitSummary {
            voluntary: 1,
            involuntary: 1,
        }
    );
}

#[test]
fn test_multi_sink_split_net_sum_invariant() {
    let mut reconciler = Ring6Reconciler::new(MultiSinkSplitPolicy::default());

    // 1. Soma líquida exata: bruto 10_000 - taxas 350 = líquido 9_650 (6_000 + 3_000 + 650).
    let valid_allocations = vec![
        SinkAllocation {
            sink_id: "sink-merchant".to_string(),
            amount_minor: 6_000,
        },
        SinkAllocation {
            sink_id: "sink-platform".to_string(),
            amount_minor: 3_000,
        },
        SinkAllocation {
            sink_id: "sink-reserve".to_string(),
            amount_minor: 650,
        },
    ];
    let finalized = reconciler
        .finalize_multi_sink_split("tenant-split", "settle-001", 10_000, 350, valid_allocations)
        .expect("split multi-sink com soma líquida exata deve finalizar");
    assert_eq!(finalized.net_amount_minor, 9_650);
    assert_eq!(finalized.allocations.len(), 3);

    // 2. Divergência de 1 centavo (subalocação) bloqueia finalização.
    let under_allocated = reconciler.finalize_multi_sink_split(
        "tenant-split",
        "settle-002",
        10_000,
        350,
        vec![
            SinkAllocation {
                sink_id: "sink-merchant".to_string(),
                amount_minor: 6_000,
            },
            SinkAllocation {
                sink_id: "sink-platform".to_string(),
                amount_minor: 3_649,
            },
        ],
    );
    assert_eq!(
        under_allocated,
        Err(Ring6Error::MultiSinkNetSumMismatch {
            gross_amount_minor: 10_000,
            fees_minor: 350,
            expected_net_minor: 9_650,
            allocated_sum_minor: 9_649,
        })
    );

    // 3. Superalocação (além do líquido) bloqueia finalização.
    let over_allocated = reconciler.finalize_multi_sink_split(
        "tenant-split",
        "settle-003",
        10_000,
        350,
        vec![
            SinkAllocation {
                sink_id: "sink-merchant".to_string(),
                amount_minor: 6_000,
            },
            SinkAllocation {
                sink_id: "sink-platform".to_string(),
                amount_minor: 3_651,
            },
        ],
    );
    assert!(matches!(
        over_allocated,
        Err(Ring6Error::MultiSinkNetSumMismatch {
            expected_net_minor: 9_650,
            allocated_sum_minor: 9_651,
            ..
        })
    ));

    // 4. Alocação negativa, sink duplicado e dupla finalização são rejeitados (fail-closed).
    let negative = reconciler.finalize_multi_sink_split(
        "tenant-split",
        "settle-004",
        10_000,
        350,
        vec![
            SinkAllocation {
                sink_id: "sink-merchant".to_string(),
                amount_minor: 9_750,
            },
            SinkAllocation {
                sink_id: "sink-clawback".to_string(),
                amount_minor: -100,
            },
        ],
    );
    assert!(matches!(
        negative,
        Err(Ring6Error::InvalidMultiSinkSplit(_))
    ));

    let duplicate_sink = reconciler.finalize_multi_sink_split(
        "tenant-split",
        "settle-005",
        10_000,
        350,
        vec![
            SinkAllocation {
                sink_id: "sink-merchant".to_string(),
                amount_minor: 5_000,
            },
            SinkAllocation {
                sink_id: "sink-merchant".to_string(),
                amount_minor: 4_650,
            },
        ],
    );
    assert!(matches!(
        duplicate_sink,
        Err(Ring6Error::InvalidMultiSinkSplit(_))
    ));

    let duplicate_settlement = reconciler.finalize_multi_sink_split(
        "tenant-split",
        "settle-001",
        10_000,
        350,
        vec![SinkAllocation {
            sink_id: "sink-merchant".to_string(),
            amount_minor: 9_650,
        }],
    );
    assert!(matches!(
        duplicate_settlement,
        Err(Ring6Error::DuplicateSettlementFinalization { .. })
    ));
}
