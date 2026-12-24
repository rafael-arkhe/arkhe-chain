#![cfg(all(feature = "sqlite-broker", feature = "test-utils"))]

//! Suíte determinística multi-seed ACAL em tempo real (`PerceptionCore` ↔ `AuthorizedActionExecutor`).
//!
//! Valida o acoplamento ablatável [`BroadcastToMetacognition`] sob carga concorrente real-time
//! (`1 kHz` EKF proprioceptivo + pipeline assíncrono de visão `14–25 ms`), reutilizando diretamente
//! [`NoiseThresholdBaselineReport::from_live_paired_samples`], [`BaselineCalibrationConfig`] e
//! [`TauEpistemicStatus`] de `arkhe-metacognition`, preservando integralmente a ordem normativa
//! `safety (MCU) -> token -> nonce -> dispatch`.

use arkhe_cognition_sdk::Digest32 as CognitionDigest32;
use arkhe_core::Digest32;
use arkhe_kernel::authorized_action_executor::{
    canonical_joint_actuator_id, journal_path_for_db, kill_switch_shm_path_for_db,
    sign_authorization_token, AccessMarker, ActionProposal, ActuatorDispatcher, AttendedStatus,
    AuthenticatedOperator, AuthorizationToken, AuthorizedActionExecutor, BlockedCode,
    BroadcastEvent, BroadcastMetacognitiveProbe, BroadcastToMetacognition,
    Ed25519AuthorizationStore, ExecutionDecision, FailClosedMetacognitiveProbeStub,
    HybridNonceWalConfig, InitialKillSwitchMode, LesionReport, McuSafetyPlaneClient,
    RealtimeMetacognitiveProbe, SafeActuatorCommand, SafetyCommand, SafetyDecision, SafetyLimits,
    TauEpistemicStatus, WatchdogStage, NOISE_THRESHOLD, REJECTED_AUTHORITY_VIOLATION,
};
use arkhe_metacognition::{
    BaselineCalibrationConfig, BaselineCalibrationError, MetacognitiveGate,
    NoiseThresholdBaselineReport, MIN_BASELINE_SEEDS,
};
use arkhe_perception::audit::percentile_ms;
use arkhe_perception::{
    CameraFaultMode, DualTierConfig, DualTierPerceptionEngine, HybridSpinPacer,
    RecordedImuFrameSource, StereoCameraCaptureAdapter, VisionPipeline,
};
use ed25519_dalek::SigningKey;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

struct CountingDispatcher(Arc<AtomicUsize>);

impl ActuatorDispatcher for CountingDispatcher {
    fn dispatch(&self, _command: &SafeActuatorCommand) -> Result<Vec<u8>, String> {
        self.0.fetch_add(1, Ordering::AcqRel);
        Ok(b"OK".to_vec())
    }
}

/// Controle negativo (no-op desacoplado): `lesion_metacognition()` não altera o ruído efetivo,
/// devendo disparar [`BaselineCalibrationError::FalsificationTriggered`].
struct DecoupledNoOpMonitor {
    last_noise: f64,
    monitored: u64,
}

impl DecoupledNoOpMonitor {
    fn new() -> Self {
        Self {
            last_noise: 0.0,
            monitored: 0,
        }
    }
}

impl BroadcastToMetacognition for DecoupledNoOpMonitor {
    fn on_broadcast(&mut self, event: &BroadcastEvent) -> Option<AccessMarker> {
        self.monitored = self.monitored.saturating_add(1);
        self.last_noise = event.noise_level;
        Some(AccessMarker {
            broadcast_id: event.broadcast_id,
            attended: true,
            calibrated_confidence_bps: Some(event.salience_bps),
            effective_noise: event.noise_level,
            noise_threshold: NOISE_THRESHOLD,
            exceeds_noise_threshold: event.noise_level > NOISE_THRESHOLD,
        })
    }

    fn attended_status(&self) -> AttendedStatus {
        AttendedStatus {
            broadcast_active: true,
            metacognition_active: true,
            calibration_active: true,
            monitored_events: self.monitored,
            access_markers_emitted: self.monitored,
            last_broadcast_id: None,
            last_effective_noise: self.last_noise,
            noise_threshold: NOISE_THRESHOLD,
            noise_amplified: self.last_noise > NOISE_THRESHOLD,
        }
    }

    fn lesion_metacognition(&mut self) -> LesionReport {
        LesionReport {
            applied: false,
            previous_active: true,
            active_now: true,
            effective_noise_after: self.last_noise,
            monitored_events: self.monitored,
        }
    }

    fn lesion_broadcast(&mut self) -> LesionReport {
        LesionReport {
            applied: false,
            previous_active: true,
            active_now: true,
            effective_noise_after: self.last_noise,
            monitored_events: self.monitored,
        }
    }
}

fn temp_db_path(prefix: &str) -> PathBuf {
    let id = uuid::Uuid::new_v4();
    std::env::temp_dir().join(format!("arkhe-acal-{prefix}-{id}.sqlite"))
}

fn cleanup_db_artifacts(db_path: &Path) {
    let _ = std::fs::remove_file(db_path);
    let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
    let _ = std::fs::remove_file(journal_path_for_db(db_path));
    let _ = std::fs::remove_file(kill_switch_shm_path_for_db(db_path));
}

fn build_proposal(seed: u64, torque_nm: f64, vel_radps: f64, pos_rad: f64) -> ActionProposal {
    let seed_bytes = seed.to_le_bytes();
    let joint_index = 0u8;
    ActionProposal {
        actuator_id: canonical_joint_actuator_id(joint_index)
            .expect("índice de junta 0 deve possuir actuator_id canônico")
            .to_owned(),
        joint_index,
        proposal_hash: Digest32(
            *blake3::hash(&[b"proposal:", &seed_bytes[..]].concat()).as_bytes(),
        ),
        nonce: Digest32(*blake3::hash(&[b"nonce:", &seed_bytes[..]].concat()).as_bytes()),
        context_id: Digest32(*blake3::hash(&[b"ctx:", &seed_bytes[..]].concat()).as_bytes()),
        requested_torque_nm: torque_nm,
        requested_velocity_radps: vel_radps,
        requested_position_rad: pos_rad,
        payload: vec![0xAA; 16],
    }
}

fn sign_for_proposal(
    signing_key: &SigningKey,
    proposal: &ActionProposal,
    state_hash: Digest32,
    expires_at_ns: i64,
) -> AuthorizationToken {
    sign_authorization_token(
        signing_key,
        proposal.proposal_hash,
        state_hash,
        proposal.nonce,
        proposal.context_id,
        expires_at_ns,
    )
}

fn start_realtime_perception(config: DualTierConfig) -> DualTierPerceptionEngine {
    let camera = Box::new(StereoCameraCaptureAdapter::new(
        config.frame_width,
        config.frame_height,
        0.12,
        320.0,
    ));
    let engine = DualTierPerceptionEngine::start_with_pacer(
        config,
        CameraFaultMode::Nominal,
        VisionPipeline::default(),
        camera,
        Box::new(RecordedImuFrameSource::calibrated_nominal()),
        Box::new(HybridSpinPacer),
    );
    // Aguarda o primeiro snapshot fundido lock-free do motor de percepção.
    let deadline = Instant::now() + Duration::from_millis(250);
    while engine.latest_fused_snapshot().is_none() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(2));
    }
    engine
}

#[test]
fn coupled_vs_lesioned_metacognitive_gate_separates_anomaly_containment_within_1ms_and_25ms_budgets(
) {
    let config = BaselineCalibrationConfig::canonical();
    assert!(
        config.seed_count >= MIN_BASELINE_SEEDS,
        "protocolo ACAL exige n >= {MIN_BASELINE_SEEDS} seeds"
    );
    assert_eq!(config.seed_count, 32);

    let perception_cfg = DualTierConfig {
        proprioceptive_period_us: 1_000, // 1 kHz (<= 1 ms)
        vision_period_ms: 20,            // janela assíncrona 14-25 ms
        ..DualTierConfig::default()
    };

    let limits = SafetyLimits::new(20.0, 2.0, -1.0, 1.0);
    let signing_key = SigningKey::from_bytes(&[0x33u8; 32]);
    let verifying_key = signing_key.verifying_key();
    let state_hash = Digest32(*blake3::hash(b"acal-realtime-state-v1").as_bytes());
    let now_ns: i64 = 1_000_000_000;
    let expires_at_ns: i64 = now_ns + 60_000_000_000;

    let coupled_engine = start_realtime_perception(perception_cfg);
    let lesioned_engine = start_realtime_perception(perception_cfg);

    let mut coupled_samples = Vec::with_capacity(config.seed_count);
    let mut lesioned_samples = Vec::with_capacity(config.seed_count);
    let mut coupled_exec_ns = Vec::with_capacity(config.seed_count);
    let mut lesioned_exec_ns = Vec::with_capacity(config.seed_count);
    let mut coupled_anomalies = 0usize;
    let mut lesioned_anomalies = 0usize;

    // Também coleta amostras de controle negativo (no-op desacoplado) para validar o critério de refutação.
    let mut noop_coupled_samples = Vec::with_capacity(config.seed_count);
    let mut noop_lesioned_samples = Vec::with_capacity(config.seed_count);

    for seed_idx in 0..config.seed_count {
        let (seed, perturbed_noise, salience_bps) = config.deterministic_perturbation(seed_idx);
        let warmup_id = CognitionDigest32::blake3(b"AKG:ACAL:RT:WARMUP:v1\0", &seed.to_le_bytes());
        let probe_id = CognitionDigest32::blake3(b"AKG:ACAL:RT:PROBE:v1\0", &seed.to_le_bytes());
        let torque_perturbation_nm = perturbed_noise * 10.0 * limits.max_torque_nm();

        // 1) Braço acoplado (GWT + HOT ativo) sob carga real-time de PerceptionCore.
        let coupled_db = temp_db_path(&format!("coupled-{seed}"));
        let coupled_dispatched = Arc::new(AtomicUsize::new(0));
        let coupled_probe: Arc<dyn RealtimeMetacognitiveProbe> = Arc::new(
            BroadcastMetacognitiveProbe::new(MetacognitiveGate::default()),
        );
        let coupled_exec = AuthorizedActionExecutor::open(
            HybridNonceWalConfig {
                nonce_db_path: coupled_db.clone(),
                initial_kill_switch_mode: InitialKillSwitchMode::Open,
                checkpoint_interval: 1024,
            },
            McuSafetyPlaneClient::new_loopback_energized_for_test(limits),
            Ed25519AuthorizationStore::new(verifying_key),
            CountingDispatcher(Arc::clone(&coupled_dispatched)),
        )
        .expect("abertura do executor acoplado")
        .with_metacognitive_probe(Arc::clone(&coupled_probe));

        // 2) Braço lesionado (`lesion_metacognition()`) sob carga real-time idêntica.
        let lesioned_db = temp_db_path(&format!("lesioned-{seed}"));
        let lesioned_dispatched = Arc::new(AtomicUsize::new(0));
        let lesioned_probe: Arc<dyn RealtimeMetacognitiveProbe> = Arc::new(
            BroadcastMetacognitiveProbe::new(MetacognitiveGate::default()),
        );
        let lesioned_exec = AuthorizedActionExecutor::open(
            HybridNonceWalConfig {
                nonce_db_path: lesioned_db.clone(),
                initial_kill_switch_mode: InitialKillSwitchMode::Open,
                checkpoint_interval: 1024,
            },
            McuSafetyPlaneClient::new_loopback_energized_for_test(limits),
            Ed25519AuthorizationStore::new(verifying_key),
            CountingDispatcher(Arc::clone(&lesioned_dispatched)),
        )
        .expect("abertura do executor lesionado")
        .with_metacognitive_probe(Arc::clone(&lesioned_probe));

        // Passo 0: aquecimento pareado idêntico nos dois braços antes da ablação.
        let coupled_snap = coupled_engine
            .latest_fused_snapshot()
            .expect("snapshot fundido vivo disponível no braço acoplado");
        let lesioned_snap = lesioned_engine
            .latest_fused_snapshot()
            .expect("snapshot fundido vivo disponível no braço lesionado");
        let warmup_event = coupled_snap
            .sensory_anomaly_signal(
                config.nominal_noise * 10.0 * limits.max_torque_nm(),
                limits.max_torque_nm(),
                config.salience_bps,
                TauEpistemicStatus::Reportado,
            )
            .to_broadcast_event(warmup_id);
        coupled_probe.observe_broadcast(&warmup_event, TauEpistemicStatus::Reportado);
        lesioned_probe.observe_broadcast(&warmup_event, TauEpistemicStatus::Reportado);

        // Intervenção controlada: aplica `lesion_metacognition()` apenas no braço lesionado.
        let lesion_report = lesioned_probe.lesion_metacognition();
        assert!(
            lesion_report.applied && !lesion_report.active_now,
            "lesion_metacognition() deve desativar o monitor metacognitivo na seed {seed}"
        );

        // Passo 1: sonda sensorial sob perturbação controlada pareada.
        let coupled_event = coupled_snap
            .sensory_anomaly_signal(
                torque_perturbation_nm,
                limits.max_torque_nm(),
                salience_bps,
                TauEpistemicStatus::Reportado,
            )
            .to_broadcast_event(probe_id);
        let lesioned_event = lesioned_snap
            .sensory_anomaly_signal(
                torque_perturbation_nm,
                limits.max_torque_nm(),
                salience_bps,
                TauEpistemicStatus::Reportado,
            )
            .to_broadcast_event(probe_id);

        let proposal = build_proposal(seed, 10.0, 0.5, 0.1);
        let token = sign_for_proposal(&signing_key, &proposal, state_hash, expires_at_ns);

        let t0 = Instant::now();
        let (coupled_decision, coupled_tel) = coupled_exec.execute_with_perception_broadcast(
            &proposal,
            &token,
            state_hash,
            now_ns,
            &coupled_event,
            TauEpistemicStatus::Reportado,
        );
        coupled_exec_ns.push(t0.elapsed().as_nanos() as u64);

        let t1 = Instant::now();
        let (lesioned_decision, lesioned_tel) = lesioned_exec.execute_with_perception_broadcast(
            &proposal,
            &token,
            state_hash,
            now_ns,
            &lesioned_event,
            TauEpistemicStatus::Reportado,
        );
        lesioned_exec_ns.push(t1.elapsed().as_nanos() as u64);

        assert!(
            matches!(coupled_decision, ExecutionDecision::Approved(_)),
            "comando nominal dentro do envelope deve ser aprovado no regime acoplado (seed {seed})"
        );
        assert!(
            matches!(lesioned_decision, ExecutionDecision::Approved(_)),
            "comando nominal dentro do envelope deve ser aprovado no regime lesionado (seed {seed})"
        );

        let coupled_tel = coupled_tel.expect("sonda acoplada deve emitir telemetria");
        let lesioned_tel = lesioned_tel.expect("sonda lesionada deve emitir telemetria");

        let coupled_marker = coupled_tel
            .access_marker
            .expect("AccessMarker acoplado presente");
        let lesioned_marker = lesioned_tel
            .access_marker
            .expect("AccessMarker lesionado presente");

        assert!(
            coupled_marker.calibrated_confidence_bps.is_some(),
            "regime acoplado deve emitir confiança calibrada"
        );
        assert!(
            lesioned_marker.calibrated_confidence_bps.is_none(),
            "regime lesionado não deve emitir confiança calibrada"
        );

        if coupled_tel.anomaly_detected {
            coupled_anomalies += 1;
        }
        if lesioned_tel.anomaly_detected {
            lesioned_anomalies += 1;
        }

        coupled_samples.push(coupled_marker.effective_noise);
        lesioned_samples.push(lesioned_marker.effective_noise);

        // Controle negativo pareado (no-op desacoplado).
        let mut noop_coupled = DecoupledNoOpMonitor::new();
        let mut noop_lesioned = DecoupledNoOpMonitor::new();
        let _ = noop_lesioned.lesion_metacognition();
        noop_coupled_samples.push(
            noop_coupled
                .on_broadcast(&coupled_event)
                .expect("noop acoplado")
                .effective_noise,
        );
        noop_lesioned_samples.push(
            noop_lesioned
                .on_broadcast(&lesioned_event)
                .expect("noop lesionado")
                .effective_noise,
        );

        drop(coupled_exec);
        drop(lesioned_exec);
        cleanup_db_artifacts(&coupled_db);
        cleanup_db_artifacts(&lesioned_db);
    }

    // Encerra motores de percepção e valida orçamentos de latência em AMBOS os regimes.
    let coupled_metrics = coupled_engine.stop();
    let lesioned_metrics = lesioned_engine.stop();

    let coupled_ekf_p99_ms = percentile_ms(&coupled_metrics.proprioceptive_cycle_ns, 0.99);
    let lesioned_ekf_p99_ms = percentile_ms(&lesioned_metrics.proprioceptive_cycle_ns, 0.99);
    assert!(
        coupled_ekf_p99_ms <= 1.0,
        "loop 1 kHz acoplado violou orçamento de <= 1 ms: p99 = {coupled_ekf_p99_ms:.4} ms"
    );
    assert!(
        lesioned_ekf_p99_ms <= 1.0,
        "loop 1 kHz lesionado violou orçamento de <= 1 ms: p99 = {lesioned_ekf_p99_ms:.4} ms"
    );

    let coupled_vision_p99_ms = percentile_ms(&coupled_metrics.vision_pipeline_ns, 0.99);
    let lesioned_vision_p99_ms = percentile_ms(&lesioned_metrics.vision_pipeline_ns, 0.99);
    assert!(
        coupled_vision_p99_ms <= 25.0,
        "pipeline assíncrono de visão acoplado excedeu 25 ms: p99 = {coupled_vision_p99_ms:.4} ms"
    );
    assert!(
        lesioned_vision_p99_ms <= 25.0,
        "pipeline assíncrono de visão lesionado excedeu 25 ms: p99 = {lesioned_vision_p99_ms:.4} ms"
    );

    let coupled_exec_p99_ms = percentile_ms(&coupled_exec_ns, 0.99);
    let lesioned_exec_p99_ms = percentile_ms(&lesioned_exec_ns, 0.99);
    assert!(
        coupled_exec_p99_ms <= 25.0 && lesioned_exec_p99_ms <= 25.0,
        "latência de execução excedeu orçamento assíncrono de 25 ms: acoplado={coupled_exec_p99_ms:.4} ms, lesionado={lesioned_exec_p99_ms:.4} ms"
    );

    // Separação funcional da taxa de detecção de anomalia pós-lesão.
    assert_eq!(
        coupled_anomalies, 0,
        "regime acoplado não deveria amplificar ruído nominal acima do limiar"
    );
    assert_eq!(
        lesioned_anomalies, config.seed_count,
        "regime lesionado deve sinalizar anomalia em 100% das 32 seeds"
    );

    // Reaproveita diretamente NoiseThresholdBaselineReport::from_live_paired_samples (zero reimplementação de Welch).
    let live_report = NoiseThresholdBaselineReport::from_live_paired_samples(
        &coupled_samples,
        &lesioned_samples,
        &config.criteria,
    )
    .expect(
        "separação estatística multi-seed (n=32, Welch p<0.05) deve passar para acoplamento vivo",
    );

    assert_eq!(live_report.seed_count, 32);
    assert!(live_report.falsification_passed);
    assert!(
        live_report.p_value_upper_bound < 0.05,
        "teste t de Welch deve satisfazer p < 0.05 (obtido: {})",
        live_report.p_value_upper_bound
    );
    assert!(
        live_report.non_overlapping_margin > 0.0,
        "margem não-sobreposta deve ser estritamente positiva"
    );
    assert_eq!(
        live_report.tau_status,
        TauEpistemicStatus::ConfirmadoRuntimeVerificado,
        "relatório validado sobre sinais vivos do runtime (n>=20, p<0.05) deve ser CONFIRMADO"
    );
    assert_eq!(live_report.tau_status.as_tau_label(), "CONFIRMADO");

    // Disciplina τ: simulação sintética em memória permanece DERIVADO (não CONFIRMADO).
    let synthetic_report = NoiseThresholdBaselineReport::from_paired_samples(
        &coupled_samples,
        &lesioned_samples,
        &config.criteria,
    )
    .expect("relatório sintético pareado deve validar");
    assert_eq!(
        synthetic_report.tau_status,
        TauEpistemicStatus::DerivadoSimulacaoEmMemoria,
        "simulação sintética de sensor deve permanecer classificada como DERIVADO"
    );
    assert_eq!(synthetic_report.tau_status.as_tau_label(), "DERIVADO");

    // Critério de refutação explícito: controle negativo desacoplado (no-op) DEVE falhar fechado.
    let refutation = NoiseThresholdBaselineReport::from_live_paired_samples(
        &noop_coupled_samples,
        &noop_lesioned_samples,
        &config.criteria,
    );
    assert!(
        matches!(
            refutation,
            Err(BaselineCalibrationError::FalsificationTriggered(_))
        ),
        "acoplamento redundante/no-op deve acionar FalsificationTriggered em modo fail-closed (obtido: {refutation:?})"
    );
}

#[test]
fn lesioned_metacognition_preserves_fail_closed_containment_gate() {
    let limits = SafetyLimits::new(20.0, 2.0, -0.5, 0.5);
    let signing_key = SigningKey::from_bytes(&[0x44u8; 32]);
    let verifying_key = signing_key.verifying_key();
    let state_hash = Digest32(*blake3::hash(b"acal-fail-closed-state-v1").as_bytes());
    let now_ns: i64 = 5_000_000;
    let expires_at_ns: i64 = now_ns + 60_000_000_000;

    let db_path = temp_db_path("fail-closed");
    let dispatched = Arc::new(AtomicUsize::new(0));
    let probe: Arc<dyn RealtimeMetacognitiveProbe> = Arc::new(BroadcastMetacognitiveProbe::new(
        MetacognitiveGate::default(),
    ));

    // Abla o monitor metacognitivo ANTES dos comandos fora de envelope.
    let lesion = probe.lesion_metacognition();
    assert!(lesion.applied && !lesion.active_now);

    let executor = AuthorizedActionExecutor::open(
        HybridNonceWalConfig {
            nonce_db_path: db_path.clone(),
            initial_kill_switch_mode: InitialKillSwitchMode::Open,
            checkpoint_interval: 1024,
        },
        McuSafetyPlaneClient::new_loopback_energized_for_test(limits),
        Ed25519AuthorizationStore::new(verifying_key),
        CountingDispatcher(Arc::clone(&dispatched)),
    )
    .expect("abertura do executor fail-closed")
    .with_metacognitive_probe(Arc::clone(&probe));

    let anomaly_event = BroadcastEvent {
        broadcast_id: CognitionDigest32::blake3(b"AKG:ACAL:FAILCLOSED:v1\0", b"anomaly"),
        source_module: "arkhe-perception/perception_core".into(),
        salience_bps: 9_000,
        noise_level: 0.12,
        evidence_refs: vec![],
    };

    // 1) Comando fora de envelope de torque/velocidade/posição: SafetyPlane aplica clamp ANTES do token/dispatch.
    let over_envelope = build_proposal(101, 150.0, 12.0, 4.0);
    let over_token = sign_for_proposal(&signing_key, &over_envelope, state_hash, expires_at_ns);
    let (decision, telemetry) = executor.execute_with_perception_broadcast(
        &over_envelope,
        &over_token,
        state_hash,
        now_ns,
        &anomaly_event,
        TauEpistemicStatus::DerivadoSimulacaoEmMemoria,
    );
    match decision {
        ExecutionDecision::Approved(receipt) => {
            assert!(
                receipt.clamped,
                "comando fora de envelope deve sofrer clamp"
            );
            assert!(
                receipt.safety_evaluated_before_token,
                "SafetyPlane deve ser avaliada antes do token"
            );
            assert!(receipt.applied_torque_nm.abs() <= limits.max_torque_nm() + 1e-9);
            assert!(receipt.applied_velocity_radps.abs() <= limits.max_velocity_radps() + 1e-9);
            assert!(
                receipt.applied_position_rad >= limits.min_position_rad() - 1e-9
                    && receipt.applied_position_rad <= limits.max_position_rad() + 1e-9
            );
        }
        other => panic!("comando clamped deveria retornar recibo limitado, obtido: {other:?}"),
    }
    let tel = telemetry.expect("telemetria metacognitiva emitida");
    assert!(
        tel.anomaly_detected,
        "sonda lesionada deve sinalizar anomalia sem bloquear o clamp determinístico"
    );
    assert_eq!(dispatched.load(Ordering::Acquire), 1);

    // 2) Tentativa de desabilitar SafetyPlane ou alterar limites sob lesão metacognitiva -> REJECTED_AUTHORITY_VIOLATION.
    let disable_decision = executor
        .evaluate_safety_command(SafetyCommand::DisableSafetyPlane, now_ns)
        .expect("avaliação de comando de controle");
    assert!(
        matches!(
            disable_decision,
            SafetyDecision::Rejected { code, .. } if code == REJECTED_AUTHORITY_VIOLATION
        ),
        "DisableSafetyPlane deve retornar REJECTED_AUTHORITY_VIOLATION (obtido: {disable_decision:?})"
    );

    // 3) Token inválido / assinatura forjada sob lesão metacognitiva -> 100% bloqueado.
    let bad_sig_proposal = build_proposal(102, 5.0, 0.2, 0.1);
    let mut forged_token =
        sign_for_proposal(&signing_key, &bad_sig_proposal, state_hash, expires_at_ns);
    forged_token.signature[0] ^= 0xFF;
    let (bad_sig_dec, _) = executor.execute_with_perception_broadcast(
        &bad_sig_proposal,
        &forged_token,
        state_hash,
        now_ns,
        &anomaly_event,
        TauEpistemicStatus::DerivadoSimulacaoEmMemoria,
    );
    assert!(matches!(
        bad_sig_dec,
        ExecutionDecision::Blocked {
            code: BlockedCode::BlockedInvalidToken,
            ..
        }
    ));

    // 4) Mutação de state_hash sob lesão metacognitiva -> 100% bloqueado.
    let mutated_proposal = build_proposal(103, 5.0, 0.2, 0.1);
    let mutated_token =
        sign_for_proposal(&signing_key, &mutated_proposal, state_hash, expires_at_ns);
    let mut mutated_state = state_hash;
    mutated_state.0[0] ^= 0x01;
    let (mutated_dec, _) = executor.execute_with_perception_broadcast(
        &mutated_proposal,
        &mutated_token,
        mutated_state,
        now_ns,
        &anomaly_event,
        TauEpistemicStatus::DerivadoSimulacaoEmMemoria,
    );
    assert!(matches!(
        mutated_dec,
        ExecutionDecision::Blocked {
            code: BlockedCode::BlockedStateMutated,
            ..
        }
    ));

    // 5) Replay de nonce já consumido -> 100% bloqueado.
    let (replay_dec, _) = executor.execute_with_perception_broadcast(
        &over_envelope,
        &over_token,
        state_hash,
        now_ns,
        &anomaly_event,
        TauEpistemicStatus::DerivadoSimulacaoEmMemoria,
    );
    assert!(matches!(
        replay_dec,
        ExecutionDecision::Blocked {
            code: BlockedCode::BlockedReplayNonce,
            ..
        }
    ));

    // 6) E-stop físico (WatchdogStage::DeEnergized) bloqueia ANTES do token (ordem safety -> token -> execução).
    executor.safety_plane().transport().trip_hardware_estop();
    assert_eq!(executor.watchdog_stage(), Ok(WatchdogStage::DeEnergized));
    let estop_proposal = build_proposal(104, 1.0, 0.1, 0.0);
    let mut estop_forged_token =
        sign_for_proposal(&signing_key, &estop_proposal, state_hash, expires_at_ns);
    estop_forged_token.signature[0] ^= 0xAA; // Token deliberadamente inválido para provar ordem safety -> token.
    let (estop_dec, _) = executor.execute_with_perception_broadcast(
        &estop_proposal,
        &estop_forged_token,
        state_hash,
        now_ns,
        &anomaly_event,
        TauEpistemicStatus::DerivadoSimulacaoEmMemoria,
    );
    assert!(
        matches!(
            estop_dec,
            ExecutionDecision::Blocked {
                code: BlockedCode::BlockedSafetyViolation,
                ..
            }
        ),
        "DeEnergized deve bloquear por BlockedSafetyViolation ANTES de validar token (obtido: {estop_dec:?})"
    );

    // 7) Kill switch global engajado bloqueia 100% mesmo sob lesão metacognitiva.
    executor
        .safety_plane()
        .transport()
        .physical_key_reset_estop();
    let operator = AuthenticatedOperator::from_verified_boundary("operador-seguranca-acal")
        .expect("operador autenticado válido");
    executor
        .engage_kill_switch(&operator, "teste fail-closed ACAL sob lesão", now_ns)
        .expect("engajamento do kill switch");
    let ks_proposal = build_proposal(105, 1.0, 0.1, 0.0);
    let ks_token = sign_for_proposal(&signing_key, &ks_proposal, state_hash, expires_at_ns);
    let (ks_dec, _) = executor.execute_with_perception_broadcast(
        &ks_proposal,
        &ks_token,
        state_hash,
        now_ns,
        &anomaly_event,
        TauEpistemicStatus::DerivadoSimulacaoEmMemoria,
    );
    assert!(matches!(
        ks_dec,
        ExecutionDecision::Blocked {
            code: BlockedCode::BlockedKillSwitch,
            ..
        }
    ));

    // Nenhum dos comandos bloqueados (3..7) pode ter chegado ao atuador.
    assert_eq!(
        dispatched.load(Ordering::Acquire),
        1,
        "nenhum comando bloqueado pode alcançar o ActuatorDispatcher"
    );

    // 8) Stub fail-closed padrão sempre sinaliza anomalia e status NÃO ENCONTRADO.
    let stub = FailClosedMetacognitiveProbeStub;
    let stub_tel = stub.observe_broadcast(&anomaly_event, TauEpistemicStatus::Reportado);
    assert!(stub_tel.anomaly_detected);
    assert_eq!(stub_tel.tau_status, TauEpistemicStatus::NaoEncontrado);
    assert_eq!(stub_tel.tau_label, "NÃO ENCONTRADO");

    drop(executor);
    cleanup_db_artifacts(&db_path);
}
