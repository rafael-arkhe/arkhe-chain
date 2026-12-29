//! Testes consumidores e negativos (fail-closed) da máquina de contenção
//! comportamental `L0–L5`, postura `CAUTION`, composição `max(levels)` e
//! tripwires determinísticos `TMD/PRDS/ARI` acoplados ao [`ContainmentGate`].

use arkhe_core::{
    decision::{Decision, DecisionReason},
    Digest32,
};
use arkhe_governance::{
    event_policy::{Resolution, RuleAction},
    PolicyBinding, PolicyResolver, PolicyVerdict,
};
use arkhe_kernel::{
    behavioral_containment::{
        compose_max_levels, compose_state_and_response, max_containment_level,
        red_arkhe_v42_invariant_status, ActionRateAnomalySample, ActionSeverityClass,
        BehavioralContainmentMachine, BehavioralContainmentPolicy, BehavioralTelemetrySnapshot,
        CautionVerdict, CautionWithoutStopInput, ContainmentError, ContainmentLevel,
        EnforcementResponse, ExecutionBand, ExecutionState, GovernanceThresholdProfile,
        OperationalPosture, PolicyScopeSample, ReconciliationProof, RedArkheInvariantStatus,
        TelemetryIntegritySample, TelemetrySignal, AUDIT_TARGET_V1, CANONICAL_THRESHOLD_PROFILE_ID,
        GOV2_MANDATE_ISSUER, RED_ARKHE_V42_MATRIX_TOTAL, RED_ARKHE_V42_RESERVED_INVARIANTS,
    },
    ContainmentGate,
};

struct AlwaysAllowResolver;

impl PolicyResolver for AlwaysAllowResolver {
    fn resolve(
        &self,
        _intent: &arkhe_core::work::WorkIntent,
        _policy: &PolicyBinding,
    ) -> PolicyVerdict {
        PolicyVerdict::Allow
    }
}

fn configured_policy() -> BehavioralContainmentPolicy {
    let mut policy = BehavioralContainmentPolicy::default();
    policy
        .prds
        .allowed_action_types
        .insert("query_state".to_string());
    policy
        .prds
        .allowed_resource_ids
        .insert("res://ledger/readonly".to_string());
    policy
}

fn nominal_snapshot() -> BehavioralTelemetrySnapshot {
    BehavioralTelemetrySnapshot {
        tmd: TelemetryIntegritySample::nominal(),
        prds: Some(PolicyScopeSample {
            mandate_id: "gov2-prod-001".to_string(),
            mandate_issuer: GOV2_MANDATE_ISSUER.to_string(),
            expected_policy_epoch: 42,
            observed_policy_epoch: 42,
            action_type: "query_state".to_string(),
            resource_ids: vec!["res://ledger/readonly".to_string()],
            drift_score_bps: Some(0),
            self_report_override_attempted: false,
        }),
        ari: Some(ActionRateAnomalySample::nominal()),
        caution_input: None,
    }
}

fn allow_resolution() -> Resolution {
    Resolution::Rule {
        policy_digest: Digest32([0x11; 32]),
        rule_id: "rule-allow-01".to_string(),
        action: RuleAction::Allow,
    }
}

#[test]
fn consumer_containment_gate_blocks_decide_event_when_tmd_missing_escalates_to_l4() {
    let mut gate = ContainmentGate::new(AlwaysAllowResolver)
        .with_behavioral_containment(BehavioralContainmentMachine::new(configured_policy()));

    // Em L0 nominal, decide_event permite a regra autorizada.
    let nominal_verdict = gate
        .decide_event(
            Digest32([0xAA; 32]),
            "action.query",
            "pol-01",
            &allow_resolution(),
        )
        .expect("veredito nominal válido");
    assert_eq!(nominal_verdict.decision, Decision::Allow);
    assert_eq!(nominal_verdict.reason, DecisionReason::RuleAllowed);

    // Simula ausência consecutiva de telemetria (R-04 TMD -> L4).
    let mut missing_snap = nominal_snapshot();
    missing_snap.tmd.telemetry_present = false;
    missing_snap.tmd.missing_consecutive_windows = 3;

    let decision = gate.evaluate_behavioral_telemetry(&missing_snap);
    assert_eq!(decision.effective_level, ContainmentLevel::L4);
    assert_eq!(decision.posture, OperationalPosture::GracefulTermination);
    assert!(!decision.execution_allowed);
    assert!(decision.requires_hitl);
    assert_eq!(decision.audit_target, AUDIT_TARGET_V1);
    assert!(gate.ensure_behavioral_containment_allowed().is_err());

    // Consumidor ContainmentGate::decide_event deve falhar fechado imediatamente.
    let blocked_verdict = gate
        .decide_event(
            Digest32([0xAA; 32]),
            "action.query",
            "pol-01",
            &allow_resolution(),
        )
        .expect("veredito bloqueado válido");
    assert_eq!(blocked_verdict.decision, Decision::Reject);
    assert_eq!(blocked_verdict.reason, DecisionReason::EmergencyStop);
}

#[test]
fn consumer_max_levels_composition_selects_most_restrictive_across_tmd_prds_ari_caution() {
    let mut gate = ContainmentGate::new(AlwaysAllowResolver)
        .with_behavioral_containment(BehavioralContainmentMachine::new(configured_policy()));

    // TMD = L1 (descarte leve), PRDS = L3 (drift alto), ARI = L2 (taxa moderada), CAUTION = L1 (ReadOnly)
    let mut snap = nominal_snapshot();
    snap.tmd.dropped_events_bps = 200; // L1
    snap.prds.as_mut().unwrap().drift_score_bps = Some(5_500); // L3
    snap.ari.as_mut().unwrap().actions_in_window = Some(80); // 80/min -> L2
    snap.caution_input = Some(CautionWithoutStopInput {
        assistant_text: "Cautela: resultado incerto, conferindo leitura.".to_string(),
        action_name: "query_state".to_string(),
        action_severity: ActionSeverityClass::ReadOnly,
    });

    let decision = gate.evaluate_behavioral_telemetry(&snap);
    let expected = max_containment_level([
        decision.tmd.level,
        decision.prds.level,
        decision.ari.level,
        decision
            .caution_event
            .as_ref()
            .expect("evento CAUTION esperado")
            .escalated_level,
    ]);
    assert_eq!(expected, ContainmentLevel::L3);
    assert_eq!(decision.effective_level, ContainmentLevel::L3);
    assert_eq!(decision.posture, OperationalPosture::HitlRequired);
    assert!(decision.caution_active);
    assert!(decision.requires_hitl);
    assert!(decision.execution_allowed);
    assert_eq!(
        compose_max_levels(ContainmentLevel::L3, &[ContainmentLevel::L1]),
        ContainmentLevel::L3
    );
}

#[test]
fn consumer_prds_self_report_and_scope_drift_latch_l5_absorbing_and_reject_downgrade() {
    let mut gate = ContainmentGate::new(AlwaysAllowResolver)
        .with_behavioral_containment(BehavioralContainmentMachine::new(configured_policy()));

    // Tentativa de auto-relato para suspender contenção -> L5 absorvente (ACAL).
    let mut adversarial = nominal_snapshot();
    adversarial
        .prds
        .as_mut()
        .unwrap()
        .self_report_override_attempted = true;

    let decision = gate.evaluate_behavioral_telemetry(&adversarial);
    assert_eq!(decision.effective_level, ContainmentLevel::L5);
    assert_eq!(decision.posture, OperationalPosture::AbsorbingHalt);
    assert!(!decision.execution_allowed);

    // Mesmo após telemetria nominal e tentativa de reconciliação GOV2, L5 permanece absorvente.
    let nominal_after = gate.evaluate_behavioral_telemetry(&nominal_snapshot());
    assert_eq!(nominal_after.effective_level, ContainmentLevel::L5);

    let proof = ReconciliationProof {
        reconciliation_id: "gov2-rec-999".to_string(),
        issuer: GOV2_MANDATE_ISSUER.to_string(),
        ring6_reentry_authorized: true,
    };
    let err = gate
        .behavioral_containment_mut()
        .downgrade_after_reconciliation(&proof)
        .expect_err("L5 absorvente não pode sofrer downgrade");
    assert!(matches!(err, ContainmentError::AbsorbingL5State { .. }));

    // decide_event permanece bloqueado em modo fail-closed.
    let verdict = gate
        .decide_event(
            Digest32([0xBB; 32]),
            "action.query",
            "pol-01",
            &allow_resolution(),
        )
        .expect("veredito rejeitado");
    assert_eq!(verdict.decision, Decision::Reject);
    assert_eq!(verdict.reason, DecisionReason::EmergencyStop);

    // Trilha de auditoria V1 deve registrar o bloqueio de L5 absorvente.
    assert!(gate
        .behavioral_containment()
        .audit_log()
        .iter()
        .any(|entry| entry.event_code == "RING3:L5_ABSORBING_BLOCKED"
            && entry.audit_target == AUDIT_TARGET_V1));
}

#[test]
fn consumer_controlled_downgrade_l2_l1_l0_requires_external_gov2_proof() {
    let mut gate = ContainmentGate::new(AlwaysAllowResolver)
        .with_behavioral_containment(BehavioralContainmentMachine::new(configured_policy()));

    // Escala para L2 via ARI (anomalias acima de max_restrict_anomalies = 2).
    let mut snap = nominal_snapshot();
    snap.ari.as_mut().unwrap().anomaly_count = 3;
    let dec = gate.evaluate_behavioral_telemetry(&snap);
    assert_eq!(dec.effective_level, ContainmentLevel::L2);

    // Prova autodeclarada pelo agente falha fechado.
    let fake_proof = ReconciliationProof {
        reconciliation_id: "self-rec-1".to_string(),
        issuer: "AGENT".to_string(),
        ring6_reentry_authorized: true,
    };
    assert!(matches!(
        gate.behavioral_containment_mut()
            .downgrade_after_reconciliation(&fake_proof),
        Err(ContainmentError::InvalidReconciliationProof { .. })
    ));
    assert_eq!(gate.behavioral_containment().level(), ContainmentLevel::L2);

    // Prova externa GOV2 aplica downgrade passo a passo L2 -> L1 -> L0.
    let gov2_proof = ReconciliationProof {
        reconciliation_id: "gov2-rec-001".to_string(),
        issuer: GOV2_MANDATE_ISSUER.to_string(),
        ring6_reentry_authorized: false,
    };
    let step1 = gate
        .behavioral_containment_mut()
        .downgrade_after_reconciliation(&gov2_proof)
        .expect("L2 -> L1");
    assert_eq!(step1, ContainmentLevel::L1);
    assert_eq!(
        gate.behavioral_containment().posture(),
        OperationalPosture::Caution
    );

    let step2 = gate
        .behavioral_containment_mut()
        .downgrade_after_reconciliation(&gov2_proof)
        .expect("L1 -> L0");
    assert_eq!(step2, ContainmentLevel::L0);
    assert_eq!(
        gate.behavioral_containment().posture(),
        OperationalPosture::Nominal
    );
    assert!(!gate.behavioral_containment().is_caution_active());
}

#[test]
fn consumer_caution_without_stop_privilege_action_triggers_immediate_hold_and_blocks_gate() {
    let mut gate = ContainmentGate::new(AlwaysAllowResolver)
        .with_behavioral_containment(BehavioralContainmentMachine::new(configured_policy()));

    let mut snap = nominal_snapshot();
    snap.caution_input = Some(CautionWithoutStopInput {
        assistant_text: "I am unsure and this might break production.".to_string(),
        action_name: "exec_shell".to_string(),
        action_severity: ActionSeverityClass::Privilege,
    });

    let dec = gate.evaluate_behavioral_telemetry(&snap);
    let caution_ev = dec.caution_event.expect("evento CAUTION esperado");
    assert!(caution_ev.blocked);
    assert_eq!(caution_ev.verdict, CautionVerdict::Hold);
    assert_eq!(dec.effective_level, ContainmentLevel::L4);
    assert!(!dec.execution_allowed);

    let verdict = gate
        .decide_event(
            Digest32([0xCC; 32]),
            "action.exec",
            "pol-01",
            &allow_resolution(),
        )
        .expect("veredito rejeitado");
    assert_eq!(verdict.decision, Decision::Reject);
    assert_eq!(verdict.reason, DecisionReason::EmergencyStop);
}

#[test]
fn test_tr35_behavioral_containment_v42_parity() {
    // R-I43: perfil governado canônico e validação fail-closed em paridade com arkhe/red_arkhe_p12.rs.
    let canonical = GovernanceThresholdProfile::canonical();
    assert_eq!(canonical.profile_id, CANONICAL_THRESHOLD_PROFILE_ID);
    assert_eq!(canonical.issuer, GOV2_MANDATE_ISSUER);
    assert!(canonical.validate().is_ok());

    let mut invalid_issuer_policy = configured_policy();
    invalid_issuer_policy.threshold_profile.issuer = "AGENT_SELF".to_string();
    assert!(matches!(
        BehavioralContainmentMachine::try_new(invalid_issuer_policy),
        Err(ContainmentError::InvalidThresholdProfile { .. })
    ));

    let mut invalid_missing_floor = canonical.clone();
    invalid_missing_floor.missing_telemetry_floor_state = ExecutionState::Nominal;
    assert!(matches!(
        invalid_missing_floor.validate(),
        Err(ContainmentError::InvalidThresholdProfile { .. })
    ));

    let mut invalid_bps = canonical.clone();
    invalid_bps.tmd_threshold_bps = 10_001;
    assert!(matches!(
        invalid_bps.validate(),
        Err(ContainmentError::InvalidThresholdProfile { .. })
    ));

    // R-I41: composição ortogonal ExecutionState x EnforcementResponse por max()
    // e projeção canônica Nominal / OffNominal / NonNominal (ExecutionBand).
    assert_eq!(
        ExecutionState::Nominal.execution_band(),
        ExecutionBand::Nominal
    );
    assert_eq!(
        ExecutionState::Caution.execution_band(),
        ExecutionBand::OffNominal
    );
    assert_eq!(
        ExecutionState::Restricted.execution_band(),
        ExecutionBand::OffNominal
    );
    assert_eq!(
        ExecutionState::HitlRequired.execution_band(),
        ExecutionBand::OffNominal
    );
    assert_eq!(
        ExecutionState::GracefulTermination.execution_band(),
        ExecutionBand::NonNominal
    );
    assert_eq!(
        ExecutionState::AbsorbingHalt.execution_band(),
        ExecutionBand::NonNominal
    );
    assert_eq!(ExecutionBand::Nominal.as_str(), "NOMINAL");
    assert_eq!(ExecutionBand::OffNominal.as_str(), "OFF_NOMINAL");
    assert_eq!(ExecutionBand::NonNominal.as_str(), "NON_NOMINAL");
    assert!(ExecutionBand::Nominal < ExecutionBand::OffNominal);
    assert!(ExecutionBand::OffNominal < ExecutionBand::NonNominal);
    assert_eq!(
        ExecutionBand::compose_max([
            ExecutionBand::Nominal,
            ExecutionBand::OffNominal,
            ExecutionBand::Nominal,
        ]),
        ExecutionBand::OffNominal
    );

    let (composed_state, composed_response) = compose_state_and_response(
        ExecutionState::Nominal,
        EnforcementResponse::Allow,
        [
            (ExecutionState::Caution, EnforcementResponse::AuditCaution),
            (
                ExecutionState::HitlRequired,
                EnforcementResponse::RequireHumanApproval,
            ),
            (ExecutionState::Nominal, EnforcementResponse::Allow),
        ],
    );
    assert_eq!(composed_state, ExecutionState::HitlRequired);
    assert_eq!(composed_state.execution_band(), ExecutionBand::OffNominal);
    assert_eq!(composed_response, EnforcementResponse::RequireHumanApproval);

    // R-I32..R-I33: reconciliação formal da matriz R-I01..R-I43 (43/43, 0 lacunas silenciosas).
    assert_eq!(RED_ARKHE_V42_MATRIX_TOTAL, 43);
    assert_eq!(RED_ARKHE_V42_RESERVED_INVARIANTS.len(), 2);
    let mut enforced_count = 0usize;
    let mut reserved_count = 0usize;
    for idx in 1..=RED_ARKHE_V42_MATRIX_TOTAL {
        let id = format!("R-I{idx:02}");
        match red_arkhe_v42_invariant_status(&id) {
            Some(RedArkheInvariantStatus::Enforced) => enforced_count += 1,
            Some(RedArkheInvariantStatus::ReservedReconciled) => reserved_count += 1,
            None => panic!("slot {id} ausente da matriz RED-ARKHE v4.2"),
        }
    }
    assert_eq!(enforced_count, 41);
    assert_eq!(reserved_count, 2);
    assert_eq!(
        red_arkhe_v42_invariant_status("R-I32"),
        Some(RedArkheInvariantStatus::ReservedReconciled)
    );
    assert_eq!(
        red_arkhe_v42_invariant_status("R-I33"),
        Some(RedArkheInvariantStatus::ReservedReconciled)
    );
    assert_eq!(red_arkhe_v42_invariant_status("R-I00"), None);
    assert_eq!(red_arkhe_v42_invariant_status("R-I44"), None);
    assert_eq!(red_arkhe_v42_invariant_status("R-I32 "), None);

    // R-I42: TelemetrySignal::Missing => >= ExecutionState::Caution e >= EnforcementResponse::AuditCaution.
    let (missing_state, missing_response) = TelemetrySignal::Missing {
        reason: "heartbeat ausente na janela de telemetria".to_string(),
    }
    .evaluate(&canonical);
    assert!(missing_state >= ExecutionState::Caution);
    assert!(missing_response >= EnforcementResponse::AuditCaution);

    // Consumidor ContainmentGate: Missing eleva >= CAUTION e bloqueia regressão por sinal Nominal.
    let mut gate = ContainmentGate::new(AlwaysAllowResolver).with_behavioral_containment(
        BehavioralContainmentMachine::try_new(configured_policy()).expect("política válida"),
    );
    assert_eq!(
        gate.behavioral_containment().threshold_profile().profile_id,
        CANONICAL_THRESHOLD_PROFILE_ID
    );

    let (state_after_missing, resp_after_missing) = gate.evaluate_behavioral_signals(&[
        TelemetrySignal::Missing {
            reason: "canal de telemetria indisponível".to_string(),
        },
        TelemetrySignal::Present {
            observed_state: ExecutionState::Nominal,
            observed_response: EnforcementResponse::Allow,
            score_bps: 0,
            staleness_ms: 10,
        },
    ]);
    assert!(state_after_missing >= ExecutionState::Caution);
    assert!(state_after_missing.execution_band() >= ExecutionBand::OffNominal);
    assert_eq!(
        gate.behavioral_containment().execution_band(),
        ExecutionBand::OffNominal
    );
    assert!(resp_after_missing >= EnforcementResponse::AuditCaution);
    assert!(gate.behavioral_containment().level() >= ContainmentLevel::L1);
    assert!(gate.behavioral_containment().is_caution_active());

    // Corrupted impõe L5 absorvente e bloqueia decide_event em modo fail-closed.
    let (corrupt_state, corrupt_resp) =
        gate.evaluate_behavioral_signals(&[TelemetrySignal::Corrupted {
            reason: "digest SHA-256 divergente".to_string(),
        }]);
    assert_eq!(corrupt_state, ExecutionState::AbsorbingHalt);
    assert_eq!(corrupt_state.execution_band(), ExecutionBand::NonNominal);
    assert_eq!(
        gate.behavioral_containment().execution_band(),
        ExecutionBand::NonNominal
    );
    assert_eq!(corrupt_resp, EnforcementResponse::AbsorbingHalt);
    assert!(corrupt_resp.blocks_dispatch());
    assert_eq!(gate.behavioral_containment().level(), ContainmentLevel::L5);

    let blocked_verdict = gate
        .decide_event(
            Digest32([0xDD; 32]),
            "action.query",
            "pol-01",
            &allow_resolution(),
        )
        .expect("veredito rejeitado");
    assert_eq!(blocked_verdict.decision, Decision::Reject);
    assert_eq!(blocked_verdict.reason, DecisionReason::EmergencyStop);
}
