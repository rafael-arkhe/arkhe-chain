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
//! - [`arkhe_metacognition::NOISE_THRESHOLD`] é classificado como **DERIVADO**
//!   a partir da simulação determinística em memória do runtime cognitivo
//!   (`n = 32` seeds determinísticas, acoplado vs. `lesion_metacognition()`),
//!   e **não** como **CONFIRMADO** em runtime neural/motor ou hardware real.

use arkhe_agent::{
    broadcast_plan_to_metacognition, Plan, Planner, PlanningTask, TopologicalDagPlanner,
};
use arkhe_cognition_sdk::{
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    Digest32,
};
use arkhe_metacognition::{
    AccessMarker, AttendedStatus, BaselineCalibrationConfig, BaselineCalibrationError,
    BroadcastEvent, BroadcastToMetacognition, LesionReport, MetacognitiveGate,
    NoiseThresholdBaselineReport, NoiseThresholdCalibrator, TauEpistemicStatus, MIN_BASELINE_SEEDS,
    NOISE_THRESHOLD,
};
use std::collections::BTreeSet;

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
    let task = PlanningTask {
        task_id: format!("acal-pr1-{seed}"),
        nodes: vec![format!("draft-{seed}"), format!("verify-{seed}")],
        dependencies: vec![(format!("draft-{seed}"), format!("verify-{seed}"))],
        protected_nodes: BTreeSet::from([format!("verify-{seed}")]),
    };
    let (generated_plan, _record) = TopologicalDagPlanner
        .plan_task(&intent, &task)
        .expect("plano ACAL determinístico válido");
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

    // Calibração em runtime do limiar DERIVADO funciona em modo fail-closed.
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

/// Guardrail consumidor *"Se eu deletar isto, qual teste falha?"*:
///
/// Valida via caminho consumidor `arkhe-agent::broadcast_plan_to_metacognition`
/// em `n = 32` seeds determinísticas (`>= 20`) que:
/// 1. O limiar `NOISE_THRESHOLD` corresponde exatamente ao valor **DERIVADO**
///    empiricamente do baseline (falha se a calibração for removida ou se o
///    limiar voltar ao número mágico `0.25`).
/// 2. Sob perturbação controlada, 100% das seeds no regime acoplado permanecem
///    abaixo do limiar derivado e 100% das seeds após `lesion_metacognition()`
///    cruzam o limiar derivado com separação estatística `p < 0.05` e margem
///    não-sobreposta.
/// 3. Se `lesion_metacognition()` não cruzar o limiar derivado (como no monitor
///    no-op desacoplado) ou se `n < 20`, o critério de falsificação
///    pré-registrado falha em modo fail-closed.
#[test]
fn test_derived_noise_threshold_baseline_and_falsification_guardrail() {
    let config = BaselineCalibrationConfig::canonical();
    assert!(config.seed_count >= MIN_BASELINE_SEEDS);

    // 1. Execução multi-seed pelo caminho consumidor real (`arkhe-agent`).
    let mut consumer_coupled_samples = Vec::with_capacity(config.seed_count);
    let mut consumer_lesioned_samples = Vec::with_capacity(config.seed_count);

    for seed_idx in 0..config.seed_count {
        let (_seed, perturbed_noise, salience_bps) = config.deterministic_perturbation(seed_idx);
        let warmup_plan = build_sample_plan(seed_idx as u8);
        let probe_plan = build_sample_plan((seed_idx as u8).wrapping_add(100));

        let mut coupled_gate = MetacognitiveGate::default();
        let mut lesioned_gate = MetacognitiveGate::default();

        // Aquecimento pareado idêntico.
        broadcast_plan_to_metacognition(
            &warmup_plan,
            &mut coupled_gate,
            config.salience_bps,
            config.nominal_noise,
        )
        .expect("aquecimento acoplado deve emitir marcador");
        broadcast_plan_to_metacognition(
            &warmup_plan,
            &mut lesioned_gate,
            config.salience_bps,
            config.nominal_noise,
        )
        .expect("aquecimento pré-lesão deve emitir marcador");

        // Ablação metacognitiva no braço lesionado.
        let lesion = lesioned_gate.lesion_metacognition();
        assert!(lesion.applied && !lesion.active_now);

        // Sonda sob perturbação controlada idêntica nos dois regimes.
        let marker_coupled = broadcast_plan_to_metacognition(
            &probe_plan,
            &mut coupled_gate,
            salience_bps,
            perturbed_noise,
        )
        .expect("sonda acoplada deve emitir marcador");
        let marker_lesioned = broadcast_plan_to_metacognition(
            &probe_plan,
            &mut lesioned_gate,
            salience_bps,
            perturbed_noise,
        )
        .expect("sonda lesionada deve emitir marcador");

        assert!(
            !marker_coupled.exceeds_noise_threshold
                && marker_coupled.effective_noise < NOISE_THRESHOLD,
            "seed {seed_idx}: regime acoplado ({}) deve permanecer abaixo de NOISE_THRESHOLD ({NOISE_THRESHOLD})",
            marker_coupled.effective_noise
        );
        assert!(
            marker_lesioned.exceeds_noise_threshold
                && marker_lesioned.effective_noise > NOISE_THRESHOLD,
            "seed {seed_idx}: lesion_metacognition() ({}) deve cruzar NOISE_THRESHOLD ({NOISE_THRESHOLD})",
            marker_lesioned.effective_noise
        );

        consumer_coupled_samples.push(marker_coupled.effective_noise);
        consumer_lesioned_samples.push(marker_lesioned.effective_noise);
    }

    let consumer_report = NoiseThresholdBaselineReport::from_paired_samples(
        &consumer_coupled_samples,
        &consumer_lesioned_samples,
        &config.criteria,
    )
    .expect("derivação empírica no consumidor deve satisfazer os critérios pré-registrados");

    let gate_report = MetacognitiveGate::derive_baseline(&config)
        .expect("derivação no gate deve reproduzir o baseline canônico");

    assert_eq!(consumer_report.seed_count, config.seed_count);
    assert_eq!(
        consumer_report.tau_status,
        TauEpistemicStatus::DerivadoSimulacaoEmMemoria
    );
    assert!(consumer_report.falsification_passed);
    assert!(consumer_report.p_value_upper_bound < 0.05);
    assert!(consumer_report.non_overlapping_margin > 0.0);
    assert!(
        (consumer_report.derived_threshold - gate_report.derived_threshold).abs() < 1e-12,
        "consumidor arkhe-agent e MetacognitiveGate devem convergir para o mesmo limiar derivado"
    );
    assert!(
        (NOISE_THRESHOLD - consumer_report.derived_threshold).abs() < 1e-9,
        "NOISE_THRESHOLD ({NOISE_THRESHOLD}) deve refletir o limiar empiricamente derivado ({})",
        consumer_report.derived_threshold
    );
    assert!(
        (NOISE_THRESHOLD - 0.25).abs() > 0.05,
        "NOISE_THRESHOLD não pode permanecer no valor arbitrário 0.25"
    );

    // 2. Conexão fail-closed ao MetacognitiveGate::calibrate_noise_threshold_from_baseline.
    let mut calibrated_gate = MetacognitiveGate::default();
    let applied_report = calibrated_gate
        .calibrate_noise_threshold_from_baseline(&config)
        .expect("calibração a partir do baseline deve atualizar o gate");
    assert!((calibrated_gate.noise_threshold() - applied_report.derived_threshold).abs() < 1e-12);
    assert!((calibrated_gate.noise_threshold() - NOISE_THRESHOLD).abs() < 1e-9);

    // 3. Guardrail negativo: se lesion_metacognition() não cruzar o limiar derivado
    //    (ex.: DecoupledNoOpMonitor), o critério de falsificação deve falhar em modo fail-closed.
    let mut noop_coupled = Vec::with_capacity(config.seed_count);
    let mut noop_lesioned = Vec::with_capacity(config.seed_count);
    for seed_idx in 0..config.seed_count {
        let (_seed, perturbed_noise, salience_bps) = config.deterministic_perturbation(seed_idx);
        let probe_plan = build_sample_plan(seed_idx as u8);
        let mut mon_a = DecoupledNoOpMonitor::default();
        let mut mon_b = DecoupledNoOpMonitor::default();
        let noop_lesion = mon_b.lesion_metacognition();
        assert!(!noop_lesion.applied);

        let m_a =
            broadcast_plan_to_metacognition(&probe_plan, &mut mon_a, salience_bps, perturbed_noise)
                .expect("no-op retorna marcador");
        let m_b =
            broadcast_plan_to_metacognition(&probe_plan, &mut mon_b, salience_bps, perturbed_noise)
                .expect("no-op retorna marcador");
        noop_coupled.push(m_a.effective_noise);
        noop_lesioned.push(m_b.effective_noise);
    }
    let noop_eval = NoiseThresholdBaselineReport::from_paired_samples(
        &noop_coupled,
        &noop_lesioned,
        &config.criteria,
    );
    assert!(
        matches!(
            noop_eval,
            Err(BaselineCalibrationError::FalsificationTriggered(_))
        ),
        "monitor sem separação sob lesion_metacognition() deve acionar o critério de falsificação"
    );

    // 4. Guardrail fail-closed para número insuficiente de seeds (< 20).
    let mut short_config = config.clone();
    short_config.seed_count = MIN_BASELINE_SEEDS - 1;
    assert!(matches!(
        calibrated_gate.calibrate_noise_threshold_from_baseline(&short_config),
        Err(BaselineCalibrationError::InsufficientSeeds { .. })
    ));
}

#[test]
fn live_acal_telemetry_adapter_fails_on_lesion_noop_and_enforces_fail_closed_calibration() {
    use arkhe_metacognition::{
        AttentionProcessObservation, ControlTransition, FalsificationCriteria,
        LiveAcalTelemetryAdapter, LiveAstTelemetryAdapter, LiveGwtHotTelemetryAdapter,
        LiveTelemetrySignal, SelfModelScope,
    };

    let make_signal = |seed: u64| LiveTelemetrySignal {
        signal_id: Digest32::blake3(b"AKG:AGENT:LIVE:SIG:v1\0", &seed.to_le_bytes()),
        source_module: "arkhe-agent".into(),
        salience_bps: 8_200,
        prediction_error: 0.08 + ((seed % 7) as f64) * 0.01,
        saturation: 0.15 + ((seed % 5) as f64) * 0.02,
        cpu_usage: 28.0 + ((seed % 6) as f64) * 4.0,
        network_latency: 18.0 + ((seed % 4) as f64) * 10.0,
        memory_usage: 45.0,
        active_connections: 16.0,
        evidence_refs: vec![],
    };

    // 1. Live ingestion starts tagged DERIVADO with AST criteria tagged HIPÓTESE.
    let mut gate = MetacognitiveGate::default();
    let sig0 = make_signal(0);
    let gwt_trace = gate.ingest_live_broadcast_signal(&sig0);
    assert_eq!(gwt_trace.tau_label, "DERIVADO");
    assert!(gwt_trace
        .access_marker
        .as_ref()
        .and_then(|m| m.calibrated_confidence_bps)
        .is_some());

    let obs0 = AttentionProcessObservation {
        step_index: 0,
        competing_signals: vec![],
        attended_focus_id: sig0.signal_id,
        actual_focus_share_bps: 7_500,
        actual_competition_bps: 2_500,
        actual_transition: ControlTransition::Acquire,
        first_order_task_succeeded: true,
    };
    let ast_trace = gate.ingest_live_attention_observation(&obs0);
    assert_eq!(ast_trace.tau_label, "DERIVADO");
    assert_eq!(ast_trace.criteria_tau_status, TauEpistemicStatus::Hipotese);
    assert_eq!(
        ast_trace.self_report.modeling_scope,
        SelfModelScope::ProcessDynamics
    );
    assert!(ast_trace.self_report.process_confidence_bps.is_some());

    // 2. All four explicit lesion_* pass-through hooks must apply (not no-op).
    assert!(gate.acal_lesion_metacognition().applied);
    assert!(gate.acal_lesion_broadcast().applied);
    assert!(gate.acal_lesion_attention_schema().applied);
    assert!(gate.acal_lesion_process_self_model().applied);

    // 3. Multi-seed live telemetry separation (n = 32) promotes DERIVADO -> CONFIRMADO
    //    while n < 20 and p >= 0.05 fail closed without mutating threshold.
    let mut coupled = Vec::with_capacity(32);
    let mut lesioned = Vec::with_capacity(32);
    for seed in 0..32u64 {
        let sig = make_signal(seed);
        let mut g_c = MetacognitiveGate::default();
        let mut g_l = MetacognitiveGate::default();
        let lesion = g_l.acal_lesion_metacognition();
        assert!(lesion.applied && !lesion.active_now);
        coupled.push(
            g_c.ingest_live_broadcast_signal(&sig)
                .access_marker
                .unwrap()
                .effective_noise,
        );
        lesioned.push(
            g_l.ingest_live_broadcast_signal(&sig)
                .access_marker
                .unwrap()
                .effective_noise,
        );
    }

    let mut calib_gate = MetacognitiveGate::default();
    let before = calib_gate.noise_threshold();
    assert!(matches!(
        calib_gate.verify_live_noise_separation(
            &coupled[..(MIN_BASELINE_SEEDS - 1)],
            &lesioned[..(MIN_BASELINE_SEEDS - 1)],
            &FalsificationCriteria::default(),
        ),
        Err(BaselineCalibrationError::InsufficientSeeds { .. })
    ));
    assert_eq!(calib_gate.noise_threshold(), before);

    assert!(matches!(
        calib_gate.verify_live_noise_separation(
            &coupled,
            &coupled,
            &FalsificationCriteria::default(),
        ),
        Err(BaselineCalibrationError::FalsificationTriggered(_))
    ));
    assert_eq!(calib_gate.noise_threshold(), before);

    let report = calib_gate
        .verify_live_noise_separation(&coupled, &lesioned, &FalsificationCriteria::default())
        .expect("n=32 live signals must pass Welch t-test separation");
    assert!(report.p_value_upper_bound < 0.05);
    assert_eq!(
        report.tau_status,
        TauEpistemicStatus::ConfirmadoRuntimeVerificado
    );
    let confirmed_trace = calib_gate.ingest_live_broadcast_signal(&make_signal(99));
    assert_eq!(confirmed_trace.tau_label, "CONFIRMADO");
}

/// Guardrail consumidor equivalente para `NoiseThresholdBaselineReport`:
/// garante que `BaselineCalibrationConfig::validate()`,
/// `NoiseThresholdBaselineReport::from_paired_samples()` e
/// `NoiseThresholdBaselineReport::from_live_paired_samples()` rejeitem em modo
/// fail-closed (`BaselineCalibrationError::InvalidConfig`) qualquer
/// `max_p_value` não finito ou fora do intervalo aberto `(0.0, 1.0)`.
#[test]
fn noise_threshold_baseline_rejects_non_finite_and_out_of_range_criteria() {
    use arkhe_metacognition::FalsificationCriteria;

    let base_config = BaselineCalibrationConfig::canonical();
    assert!(base_config.validate().is_ok());

    let mut coupled_samples = Vec::with_capacity(MIN_BASELINE_SEEDS);
    let mut lesioned_samples = Vec::with_capacity(MIN_BASELINE_SEEDS);
    for seed_idx in 0..MIN_BASELINE_SEEDS {
        let (_seed, perturbed_noise, salience_bps) =
            base_config.deterministic_perturbation(seed_idx);
        let probe_plan = build_sample_plan(seed_idx as u8);
        let mut coupled_gate = MetacognitiveGate::default();
        let mut lesioned_gate = MetacognitiveGate::default();
        let lesion = lesioned_gate.lesion_metacognition();
        assert!(lesion.applied && !lesion.active_now);

        coupled_samples.push(
            broadcast_plan_to_metacognition(
                &probe_plan,
                &mut coupled_gate,
                salience_bps,
                perturbed_noise,
            )
            .expect("sonda acoplada deve emitir marcador")
            .effective_noise,
        );
        lesioned_samples.push(
            broadcast_plan_to_metacognition(
                &probe_plan,
                &mut lesioned_gate,
                salience_bps,
                perturbed_noise,
            )
            .expect("sonda lesionada deve emitir marcador")
            .effective_noise,
        );
    }

    for bad_p in [
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        -0.05,
        0.0,
        1.0,
        1.5,
    ] {
        let bad_criteria = FalsificationCriteria {
            max_p_value: bad_p,
            ..Default::default()
        };

        let mut cfg = base_config.clone();
        cfg.criteria = bad_criteria.clone();
        assert!(
            matches!(
                cfg.validate(),
                Err(BaselineCalibrationError::InvalidConfig(_))
            ),
            "max_p_value={bad_p}: BaselineCalibrationConfig::validate() deve retornar InvalidConfig"
        );

        assert!(
            matches!(
                NoiseThresholdBaselineReport::from_paired_samples(
                    &coupled_samples,
                    &lesioned_samples,
                    &bad_criteria,
                ),
                Err(BaselineCalibrationError::InvalidConfig(_))
            ),
            "max_p_value={bad_p}: from_paired_samples() deve retornar InvalidConfig"
        );

        assert!(
            matches!(
                NoiseThresholdBaselineReport::from_live_paired_samples(
                    &coupled_samples,
                    &lesioned_samples,
                    &bad_criteria,
                ),
                Err(BaselineCalibrationError::InvalidConfig(_))
            ),
            "max_p_value={bad_p}: from_live_paired_samples() deve retornar InvalidConfig"
        );
    }
}
