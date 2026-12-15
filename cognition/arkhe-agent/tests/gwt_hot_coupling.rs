//! Teste de integração do PR 1 do protocolo ACAL (acoplamento ablatável GWT ↔ HOT)
//! no crate consumidor `arkhe-agent`.
//!
//! # Honestidade epistemológica (disciplina τ)
//! - Este teste (`test_gwt_hot_coupling_is_ablatable_and_behavioral`) exercita
//!   um **contrato de transição de estado** determinístico entre o produtor de
//!   broadcast (`arkhe-agent`) e o monitor metacognitivo (`MetacognitiveGate`
//!   em `arkhe-metacognition`).
//! - Ele **não** alega efeito comportamental em runtime neural, motor ou
//!   `ActionGate` on-chain, refletindo a maturidade atual do gate determinístico
//!   em memória neste crate.
//! - [`arkhe_metacognition::NOISE_THRESHOLD`] é utilizado explicitamente como
//!   **HIPÓTESE** provisória calibrável em runtime, a ser derivada de baseline
//!   empírico em etapas futuras (não constante consolidada de literatura).

use arkhe_agent::{broadcast_plan_to_metacognition, plan, Plan, PlanStep};
use arkhe_cognition_sdk::{
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    Digest32,
};
use arkhe_metacognition::{
    AccessMarker, AttendedStatus, BroadcastEvent, BroadcastToMetacognition, LesionReport,
    MetacognitiveGate, NOISE_THRESHOLD,
};

fn build_sample_plan(seed: u8) -> Plan {
    let intent = WorkIntent {
        requested_by: "acal-pr1-consumer".into(),
        intent_type: WorkIntentType::Publish,
        target: Digest32([seed; 32]),
        parameters_digest: Digest32([seed.wrapping_add(1); 32]),
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity(Digest32([seed.wrapping_add(2); 32])),
        claimed_created_at: 1_700_000_000,
    };
    let steps = vec![
        PlanStep {
            step_id: format!("s-{seed}-1"),
            action: "draft".into(),
            protected: false,
        },
        PlanStep {
            step_id: format!("s-{seed}-2"),
            action: "verify".into(),
            protected: true,
        },
    ];
    let (generated_plan, _record) = plan(&intent, steps);
    generated_plan
}

/// Implementação desacoplada (no-op) de [`BroadcastToMetacognition`] usada no
/// Caso 4 para demonstrar que tornar os hooks no-op ou remover o acoplamento
/// viola o contrato verificável de ablação.
#[derive(Debug, Default)]
struct DecoupledNoOpMonitor {
    last_noise: f64,
    seen: u64,
    last_id: Option<Digest32>,
}

impl BroadcastToMetacognition for DecoupledNoOpMonitor {
    fn on_broadcast(&mut self, event: &BroadcastEvent) -> Option<AccessMarker> {
        self.seen = self.seen.saturating_add(1);
        self.last_id = Some(event.broadcast_id);
        self.last_noise = event.noise_level;
        Some(AccessMarker {
            broadcast_id: event.broadcast_id,
            attended: true,
            calibrated_confidence_bps: Some(event.salience_bps.min(10_000)),
            effective_noise: event.noise_level,
            noise_threshold: NOISE_THRESHOLD,
            exceeds_noise_threshold: event.noise_level > NOISE_THRESHOLD,
        })
    }

    fn attended_status(&self) -> AttendedStatus {
        AttendedStatus {
            broadcast_active: true,
            metacognition_active: true,
            calibration_active: false,
            monitored_events: self.seen,
            access_markers_emitted: self.seen,
            last_broadcast_id: self.last_id,
            last_effective_noise: self.last_noise,
            noise_threshold: NOISE_THRESHOLD,
            noise_amplified: self.last_noise > NOISE_THRESHOLD,
        }
    }

    fn lesion_metacognition(&mut self) -> LesionReport {
        // No-op proposital: ausência de acoplamento real entre GWT e HOT.
        LesionReport {
            applied: false,
            previous_active: false,
            active_now: false,
            effective_noise_after: self.last_noise,
            monitored_events: self.seen,
        }
    }

    fn lesion_broadcast(&mut self) -> LesionReport {
        // No-op proposital: canal de broadcast não é ablatável.
        LesionReport {
            applied: false,
            previous_active: false,
            active_now: false,
            effective_noise_after: self.last_noise,
            monitored_events: self.seen,
        }
    }
}

/// Verifica mecanicamente o contrato ablatável GWT ↔ HOT sobre qualquer
/// consumidor de [`BroadcastToMetacognition`].
///
/// Retorna `Err` se:
/// - o modo acoplado não emitir marcadores com calibração ativa;
/// - `lesion_metacognition()` for no-op ou não provocar amplificação de ruído
///   acima de `NOISE_THRESHOLD`;
/// - `lesion_broadcast()` for no-op ou continuar entregando eventos ao monitor.
fn verify_ablatable_gwt_hot_contract<M: BroadcastToMetacognition>(
    mut coupled_for_meta_lesion: M,
    mut coupled_for_broadcast_lesion: M,
) -> Result<(), &'static str> {
    let nominal_noise = 0.10;
    assert!(nominal_noise < NOISE_THRESHOLD);

    let plan_1 = build_sample_plan(10);
    let plan_2 = build_sample_plan(20);

    // 1. Regime acoplado completo: access markers + calibração ativa + ruído contido.
    let marker_1 = broadcast_plan_to_metacognition(
        &plan_1,
        &mut coupled_for_meta_lesion,
        8_500,
        nominal_noise,
    )
    .ok_or("broadcast acoplado não emitiu AccessMarker")?;
    let status_coupled = coupled_for_meta_lesion.attended_status();
    if !marker_1.attended
        || marker_1.calibrated_confidence_bps.is_none()
        || !status_coupled.calibration_active
        || marker_1.effective_noise > NOISE_THRESHOLD
        || marker_1.exceeds_noise_threshold
    {
        return Err("regime acoplado sem calibração ativa ou com ruído não contido");
    }

    // 2. Ablação do monitor metacognitivo: deve aplicar lesão e amplificar ruído > NOISE_THRESHOLD.
    let meta_lesion = coupled_for_meta_lesion.lesion_metacognition();
    if !meta_lesion.applied || !meta_lesion.previous_active || meta_lesion.active_now {
        return Err("lesion_metacognition foi no-op ou não desativou o monitor");
    }
    let marker_after_meta_lesion = broadcast_plan_to_metacognition(
        &plan_2,
        &mut coupled_for_meta_lesion,
        8_500,
        nominal_noise,
    )
    .ok_or("broadcast após lesion_metacognition não retornou marcador")?;
    let status_after_meta_lesion = coupled_for_meta_lesion.attended_status();
    if marker_after_meta_lesion.calibrated_confidence_bps.is_some()
        || status_after_meta_lesion.calibration_active
        || marker_after_meta_lesion.effective_noise <= NOISE_THRESHOLD
        || !marker_after_meta_lesion.exceeds_noise_threshold
        || !status_after_meta_lesion.noise_amplified
    {
        return Err("lesion_metacognition não causou perda de calibração e amplificação de ruído acima de NOISE_THRESHOLD");
    }

    // 3. Ablação do broadcast: monitor fica sem eventos para monitorar.
    let bc_lesion = coupled_for_broadcast_lesion.lesion_broadcast();
    if !bc_lesion.applied || !bc_lesion.previous_active || bc_lesion.active_now {
        return Err("lesion_broadcast foi no-op ou não desativou o canal");
    }
    let marker_after_bc_lesion = broadcast_plan_to_metacognition(
        &plan_1,
        &mut coupled_for_broadcast_lesion,
        8_500,
        nominal_noise,
    );
    let status_after_bc_lesion = coupled_for_broadcast_lesion.attended_status();
    if marker_after_bc_lesion.is_some()
        || status_after_bc_lesion.broadcast_active
        || status_after_bc_lesion.monitored_events != 0
        || status_after_bc_lesion.access_markers_emitted != 0
        || status_after_bc_lesion.last_broadcast_id.is_some()
    {
        return Err("lesion_broadcast não isolou o monitor de novos eventos");
    }

    Ok(())
}

/// Valida os 4 cenários do PR 1 do protocolo ACAL (contrato de transição de
/// estado determinístico entre `arkhe-agent` e `MetacognitiveGate`).
#[test]
fn test_gwt_hot_coupling_is_ablatable_and_behavioral() {
    let nominal_noise = 0.10;
    let plan_a = build_sample_plan(1);
    let plan_b = build_sample_plan(2);
    let plan_c = build_sample_plan(3);

    // -------------------------------------------------------------------------
    // Caso 1: Sistema completo (acoplado) — access markers + calibração ativa
    // -------------------------------------------------------------------------
    let mut gate = MetacognitiveGate::default();
    assert_eq!(gate.noise_threshold(), NOISE_THRESHOLD);

    let marker_a = broadcast_plan_to_metacognition(&plan_a, &mut gate, 9_000, nominal_noise)
        .expect("canal acoplado deve emitir AccessMarker");
    assert!(marker_a.attended);
    assert_eq!(marker_a.broadcast_id, plan_a.plan_digest);
    assert!(marker_a.calibrated_confidence_bps.is_some());
    assert!(marker_a.effective_noise <= NOISE_THRESHOLD);
    assert!(!marker_a.exceeds_noise_threshold);

    let status_coupled = gate.attended_status();
    assert!(status_coupled.broadcast_active);
    assert!(status_coupled.metacognition_active);
    assert!(status_coupled.calibration_active);
    assert_eq!(status_coupled.monitored_events, 1);
    assert_eq!(status_coupled.access_markers_emitted, 1);
    assert_eq!(status_coupled.last_broadcast_id, Some(plan_a.plan_digest));
    assert!(!status_coupled.noise_amplified);

    // Calibração em runtime do limiar provisório (HIPÓTESE) funciona em modo fail-closed.
    assert!(gate.set_noise_threshold(0.0).is_err());
    assert!(gate.set_noise_threshold(f64::NAN).is_err());
    gate.set_noise_threshold(NOISE_THRESHOLD)
        .expect("limiar finito positivo deve ser aceito em runtime");

    // -------------------------------------------------------------------------
    // Caso 2: lesion_metacognition() — amplificação de ruído acima de NOISE_THRESHOLD
    // -------------------------------------------------------------------------
    let lesion_meta = gate.lesion_metacognition();
    assert!(lesion_meta.applied);
    assert!(lesion_meta.previous_active);
    assert!(!lesion_meta.active_now);

    let marker_b = broadcast_plan_to_metacognition(&plan_b, &mut gate, 9_000, nominal_noise)
        .expect("broadcast permanece ativo após lesion_metacognition");
    assert!(marker_b.attended);
    assert!(marker_b.calibrated_confidence_bps.is_none());
    assert!(
        marker_b.effective_noise > NOISE_THRESHOLD,
        "ruído efetivo ({}) deve exceder NOISE_THRESHOLD ({}) após ablação metacognitiva",
        marker_b.effective_noise,
        NOISE_THRESHOLD
    );
    assert!(marker_b.exceeds_noise_threshold);

    let marker_c = broadcast_plan_to_metacognition(&plan_c, &mut gate, 9_000, nominal_noise)
        .expect("broadcast continua ativo em passos subsequentes");
    assert!(
        marker_c.effective_noise > marker_b.effective_noise,
        "ruído sem regulação metacognitiva deve amplificar entre chamadas ({} > {})",
        marker_c.effective_noise,
        marker_b.effective_noise
    );

    let status_lesioned_meta = gate.attended_status();
    assert!(status_lesioned_meta.broadcast_active);
    assert!(!status_lesioned_meta.metacognition_active);
    assert!(!status_lesioned_meta.calibration_active);
    assert!(status_lesioned_meta.noise_amplified);
    assert_eq!(status_lesioned_meta.monitored_events, 3);

    // -------------------------------------------------------------------------
    // Caso 3: lesion_broadcast() — monitor fica sem eventos para monitorar
    // -------------------------------------------------------------------------
    let mut gate_bc = MetacognitiveGate::default();
    let lesion_bc = gate_bc.lesion_broadcast();
    assert!(lesion_bc.applied);
    assert!(lesion_bc.previous_active);
    assert!(!lesion_bc.active_now);

    let dropped_marker =
        broadcast_plan_to_metacognition(&plan_a, &mut gate_bc, 9_000, nominal_noise);
    assert!(
        dropped_marker.is_none(),
        "broadcast lesionado não deve entregar evento ao monitor"
    );

    let status_lesioned_bc = gate_bc.attended_status();
    assert!(!status_lesioned_bc.broadcast_active);
    assert!(status_lesioned_bc.metacognition_active);
    assert!(!status_lesioned_bc.calibration_active);
    assert_eq!(status_lesioned_bc.monitored_events, 0);
    assert_eq!(status_lesioned_bc.access_markers_emitted, 0);
    assert_eq!(status_lesioned_bc.last_broadcast_id, None);

    // -------------------------------------------------------------------------
    // Caso 4: Contraste sem acoplamento — lesion_metacognition() é no-op e falha
    //         o contrato verificável de ablação
    // -------------------------------------------------------------------------
    assert!(
        verify_ablatable_gwt_hot_contract(
            MetacognitiveGate::default(),
            MetacognitiveGate::default(),
        )
        .is_ok(),
        "implementação acoplada real deve satisfazer o contrato ablatável GWT ↔ HOT"
    );

    let mut noop = DecoupledNoOpMonitor::default();
    let noop_lesion = noop.lesion_metacognition();
    assert!(!noop_lesion.applied);
    let noop_marker = broadcast_plan_to_metacognition(&plan_b, &mut noop, 9_000, nominal_noise)
        .expect("no-op ainda devolve marcador sem acoplamento");
    assert!(
        noop_marker.effective_noise <= NOISE_THRESHOLD,
        "no cenário desacoplado, lesion_metacognition() é no-op e não amplifica ruído"
    );

    let decoupled_result = verify_ablatable_gwt_hot_contract(
        DecoupledNoOpMonitor::default(),
        DecoupledNoOpMonitor::default(),
    );
    assert!(
        decoupled_result.is_err(),
        "remover o acoplamento ou transformar os hooks em no-op deve falhar o contrato"
    );
}
