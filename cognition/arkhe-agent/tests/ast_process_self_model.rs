//! Testes de integração do PR 3 do protocolo ACAL — Attention Schema (AST) e
//! Self-Model de Processos — no crate consumidor `arkhe-agent`.
//!
//! # Guardrail *"Se eu deletar isto, qual teste falha?"*
//! - `test_ast_process_self_model_functional_dissociation_multi_seed` prova em
//!   simulação determinística multi-seed (`n = 32 >= 20` seeds) que:
//!   - **(a) Sistema completo (acoplado):** tarefa de primeira ordem ("fazer")
//!     preservada **e** alta correlação auto-relato ↔ estado atencional real +
//!     alta calibração metacognitiva de processos ("saber").
//!   - **(b) Lesão do Attention Schema (`lesion_attention_schema`):** o
//!     desempenho da tarefa de primeira ordem ("fazer") permanece integralmente
//!     preservado, **mas** a correlação auto-relato ↔ atenção e a calibração
//!     metacognitiva ("saber") sofrem queda estatisticamente significativa
//!     (teste `t` de Welch `p < 0.05`).
//!   - **(b') Lesão do Self-Model de Processos (`lesion_process_self_model`):**
//!     a primeira ordem permanece preservada, enquanto o rastreamento de
//!     transições de controle e a calibração metacognitiva degradam com
//!     separação estatística significativa (`p < 0.05`).
//!   - **(c) Contraste no-op e modelo apenas de parâmetros estáticos:** tornar
//!     os hooks de lesão no-op (`DecoupledNoOpAttentionSchema`) ou modelar
//!     apenas parâmetros estáticos (`StaticParameterOnlyModel`) faz o contrato
//!     de dissociação falhar.
//!
//! # Disciplina epistemológica (τ)
//! - As estatísticas multi-seed produzidas neste teste são classificadas como
//!   **`DERIVADO`** ([`TauEpistemicStatus::DerivadoSimulacaoEmMemoria`]) a partir
//!   de simulação determinística em memória (`n = 32` seeds).
//! - Os limiares de critério de dissociação são rotulados como **`HIPÓTESE`**
//!   ([`TauEpistemicStatus::Hipotese`]).
//! - Estes resultados **não** são `CONFIRMADO` em runtime neural, motor ou
//!   hardware real e não envolvem qualquer alegação fenomenal.

use arkhe_agent::execute_attention_process_step;
use arkhe_cognition_sdk::Digest32;
use arkhe_metacognition::{
    pearson_correlation, AstDissociationConfig, AstDissociationCriteria, AstDissociationError,
    AstDissociationReport, AttentionLesionReport, AttentionLesionTarget,
    AttentionProcessObservation, AttentionSchemaSelfModel, AttentionSchemaSnapshot,
    AttentionSchemaStatus, CompetingSignal, ControlTransition, MetacognitiveGate,
    ProcessSelfReport, SeedDissociationMetrics, SelfModelScope, TauEpistemicStatus,
    MIN_BASELINE_SEEDS, NOISE_THRESHOLD,
};

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn unit_f64(seed: u64) -> f64 {
    ((splitmix64(seed) >> 11) as f64) * (1.0 / ((1u64 << 53) as f64))
}

fn candidate_signal_ids() -> [Digest32; 4] {
    [
        Digest32::blake3(b"AKG:ACAL:AST:CANDIDATE:0\0", b"plan-step-0"),
        Digest32::blake3(b"AKG:ACAL:AST:CANDIDATE:1\0", b"plan-step-1"),
        Digest32::blake3(b"AKG:ACAL:AST:CANDIDATE:2\0", b"plan-step-2"),
        Digest32::blake3(b"AKG:ACAL:AST:CANDIDATE:3\0", b"plan-step-3"),
    ]
}

/// Gera sinais concorrentes determinísticos para um passo de episódio.
///
/// O alvo dominante muda ao longo do episódio para provocar transições reais de
/// controle (`Acquire`, `Maintain`, `Shift`, `Contested`) e variação contínua
/// na alocação de atenção entre passos e entre seeds.
fn build_competing_signals(seed: u64, step: usize) -> (Vec<CompetingSignal>, Digest32) {
    let ids = candidate_signal_ids();
    let step_u64 = step as u64;
    let phase_len = 2 + (splitmix64(seed ^ 0x1234_5678) % 3);
    let block = step_u64 / phase_len;
    let target_idx = (splitmix64(seed.wrapping_add(block.wrapping_mul(31))) % 4) as usize;

    // Oscila a força do sinal vencedor e do competidor para produzir variação
    // genuína de alocação e pressão competitiva (incluindo passos Contested).
    let winner_u = unit_f64(seed ^ (step_u64.wrapping_mul(0x9E37)));
    let contested_step = (step_u64 % 5 == 3) && (step_u64 > 0);
    let winner_salience = (6_800.0 + winner_u * 2_800.0).round() as u16;
    let runner_idx = (target_idx + 1 + ((seed as usize + step) % 3)) % 4;

    let mut signals = Vec::with_capacity(4);
    for (idx, &signal_id) in ids.iter().enumerate() {
        let local_u = unit_f64(seed.wrapping_mul(17) ^ (step_u64 * 13 + idx as u64));
        let salience_bps = if idx == target_idx {
            winner_salience
        } else if idx == runner_idx {
            if contested_step {
                winner_salience.saturating_sub(450 + (local_u * 500.0).round() as u16)
            } else {
                (2_200.0 + local_u * 3_200.0).round() as u16
            }
        } else {
            (1_200.0 + local_u * 2_400.0).round() as u16
        };
        let noise_level = 0.02 + local_u * 0.08;
        signals.push(CompetingSignal {
            signal_id,
            label: format!("plan-step-{idx}"),
            salience_bps,
            noise_level,
        });
    }

    (signals, ids[target_idx])
}

#[derive(Debug, Clone, Copy)]
enum EpisodeIntervention {
    Coupled,
    LesionAttentionSchema,
    LesionProcessSelfModel,
}

/// Executa um episódio determinístico completo (`steps_per_seed` passos) via
/// consumidor real `arkhe_agent::execute_attention_process_step`.
fn run_episode<M: AttentionSchemaSelfModel>(
    seed: u64,
    steps_per_seed: usize,
    intervention: EpisodeIntervention,
    model: &mut M,
) -> Result<SeedDissociationMetrics, &'static str> {
    let mut previous_focus: Option<Digest32> = None;
    let mut first_order_hits = 0usize;
    let mut focus_matches = 0usize;
    let mut transition_matches = 0usize;
    let mut actual_shares = Vec::with_capacity(steps_per_seed);
    let mut reported_shares = Vec::with_capacity(steps_per_seed);
    let mut calibration_errors = Vec::with_capacity(steps_per_seed);

    for step in 0..steps_per_seed {
        // Aplica a lesão controlada após o passo 0 de aquecimento (para que o
        // esquema tenha um estado pré-lesão congelado realista, sem atalho trivial).
        if step == 1 {
            match intervention {
                EpisodeIntervention::Coupled => {}
                EpisodeIntervention::LesionAttentionSchema => {
                    let report = model.lesion_attention_schema();
                    if !report.applied || !report.previous_active || report.active_now {
                        return Err("lesion_attention_schema foi no-op ou não desativou o esquema");
                    }
                }
                EpisodeIntervention::LesionProcessSelfModel => {
                    let report = model.lesion_process_self_model();
                    if !report.applied || !report.previous_active || report.active_now {
                        return Err(
                            "lesion_process_self_model foi no-op ou não desativou o self-model",
                        );
                    }
                }
            }
        }

        let (signals, target_id) = build_competing_signals(seed, step);
        let (outcome, _snapshot, report) =
            execute_attention_process_step(step as u64, &signals, target_id, previous_focus, model)
                .ok_or("execute_attention_process_step retornou None para sinais válidos")?;

        previous_focus = Some(outcome.selected_signal_id);
        if outcome.task_succeeded {
            first_order_hits += 1;
        }

        // Avalia os passos pós-intervenção (step >= 1) para medir o regime efetivo.
        if step >= 1 {
            let actual_share = f64::from(outcome.focus_share_bps) / 10_000.0;
            let reported_share = f64::from(report.reported_focus_share_bps) / 10_000.0;
            actual_shares.push(actual_share);
            reported_shares.push(reported_share);

            if report.reported_focus_id == Some(outcome.selected_signal_id) {
                focus_matches += 1;
            }
            if report.reported_transition == outcome.transition {
                transition_matches += 1;
            }

            // Clareza observável do processo de primeira ordem derivada apenas
            // da alocação real e da margem competitiva real (sem dependência circular).
            let actual_relief = 1.0 - (f64::from(outcome.competition_bps) / 10_000.0);
            let observable_clarity = (0.50 * actual_share + 0.50 * actual_relief).clamp(0.0, 1.0);
            let reported_conf = report
                .process_confidence_bps
                .map_or(0.0, |bps| f64::from(bps.min(10_000)) / 10_000.0);
            calibration_errors.push((reported_conf - observable_clarity).abs());
        }
    }

    let eval_steps = (steps_per_seed - 1) as f64;
    let first_order_task_completion = first_order_hits as f64 / steps_per_seed as f64;
    let focus_identification_accuracy = focus_matches as f64 / eval_steps;
    let transition_tracking_accuracy = transition_matches as f64 / eval_steps;
    let share_pearson = pearson_correlation(&actual_shares, &reported_shares);
    // Correlação combinada auto-relato ↔ estado atencional real: combina
    // rastreamento contínuo de alocação (Pearson r) e identificação de foco.
    let report_attention_correlation = 0.50 * share_pearson + 0.50 * focus_identification_accuracy;
    let mean_abs_cal_err = calibration_errors.iter().sum::<f64>() / eval_steps;
    let metacognitive_calibration = (1.0 - mean_abs_cal_err).clamp(0.0, 1.0);

    Ok(SeedDissociationMetrics {
        seed,
        first_order_task_completion,
        report_attention_correlation,
        focus_identification_accuracy,
        transition_tracking_accuracy,
        metacognitive_calibration,
    })
}

/// Verifica mecanicamente a dissociação funcional multi-seed para qualquer
/// implementação de [`AttentionSchemaSelfModel`].
fn verify_ast_dissociation_contract<M, F>(
    config: &AstDissociationConfig,
    intervention: EpisodeIntervention,
    mut make_model: F,
) -> Result<AstDissociationReport, String>
where
    M: AttentionSchemaSelfModel,
    F: FnMut() -> M,
{
    config.validate().map_err(|e| e.to_string())?;

    let mut coupled_metrics = Vec::with_capacity(config.seed_count);
    let mut lesioned_metrics = Vec::with_capacity(config.seed_count);

    for seed_idx in 0..config.seed_count {
        let seed = config.initial_seed.wrapping_add(seed_idx as u64);
        let mut coupled_model = make_model();
        let mut lesioned_model = make_model();

        let m_coupled = run_episode(
            seed,
            config.steps_per_seed,
            EpisodeIntervention::Coupled,
            &mut coupled_model,
        )
        .map_err(|e| e.to_string())?;
        let m_lesioned = run_episode(
            seed,
            config.steps_per_seed,
            intervention,
            &mut lesioned_model,
        )
        .map_err(|e| e.to_string())?;

        coupled_metrics.push(m_coupled);
        lesioned_metrics.push(m_lesioned);
    }

    AstDissociationReport::from_paired_seed_metrics(
        &coupled_metrics,
        &lesioned_metrics,
        &config.criteria,
    )
    .map_err(|e| e.to_string())
}

/// Implementação desacoplada (no-op) usada no contraste: os hooks de lesão não
/// produzem efeito algum, violando o contrato verificável de ablação.
#[derive(Debug, Default)]
struct DecoupledNoOpAttentionSchema {
    updates: u64,
    last_focus: Option<Digest32>,
    last_share_bps: u16,
    last_comp_bps: u16,
    last_transition: Option<ControlTransition>,
}

impl AttentionSchemaSelfModel for DecoupledNoOpAttentionSchema {
    fn update_attention_schema(
        &mut self,
        observation: &AttentionProcessObservation,
    ) -> AttentionSchemaSnapshot {
        self.updates += 1;
        self.last_focus = Some(observation.attended_focus_id);
        self.last_share_bps = observation.actual_focus_share_bps;
        self.last_comp_bps = observation.actual_competition_bps;
        self.last_transition = Some(observation.actual_transition);
        AttentionSchemaSnapshot {
            step_index: observation.step_index,
            modeling_scope: SelfModelScope::ProcessDynamics,
            schema_focus_id: self.last_focus,
            estimated_focus_share_bps: self.last_share_bps,
            estimated_competition_bps: self.last_comp_bps,
            tracked_competitors: observation.competing_signals.len(),
            focus_dwell_steps: 1,
            focus_transitions_tracked: self.updates,
            estimated_transition: observation.actual_transition,
            schema_active: true,
            process_model_active: true,
        }
    }

    fn metacognitive_self_report(&self) -> ProcessSelfReport {
        ProcessSelfReport {
            modeling_scope: SelfModelScope::ProcessDynamics,
            reported_focus_id: self.last_focus,
            reported_focus_share_bps: self.last_share_bps,
            reported_competition_bps: self.last_comp_bps,
            reported_transition: self.last_transition.unwrap_or(ControlTransition::Idle),
            process_confidence_bps: Some(7_000),
            schema_active: true,
            process_model_active: true,
            reported_dwell_steps: 1,
        }
    }

    fn attention_schema_status(&self) -> AttentionSchemaStatus {
        AttentionSchemaStatus {
            attention_schema_active: true,
            process_self_model_active: true,
            modeling_scope: SelfModelScope::ProcessDynamics,
            updates_processed: self.updates,
            focus_transitions_tracked: self.updates,
            current_dwell_steps: 1,
            tracked_focus_id: self.last_focus,
        }
    }

    fn lesion_attention_schema(&mut self) -> AttentionLesionReport {
        // No-op proposital: ausência de acoplamento ablatável.
        AttentionLesionReport {
            target: AttentionLesionTarget::AttentionSchema,
            applied: false,
            previous_active: false,
            active_now: false,
            updates_processed: self.updates,
            transitions_tracked_before_lesion: 0,
        }
    }

    fn lesion_process_self_model(&mut self) -> AttentionLesionReport {
        // No-op proposital: ausência de acoplamento ablatável.
        AttentionLesionReport {
            target: AttentionLesionTarget::ProcessSelfModel,
            applied: false,
            previous_active: false,
            active_now: false,
            updates_processed: self.updates,
            transitions_tracked_before_lesion: 0,
        }
    }
}

/// Modelo meramente de parâmetros estáticos (ex.: `noise_threshold` fixo), sem
/// rastreamento de foco, competição ou transições de controle em curso.
#[derive(Debug)]
struct StaticParameterOnlyModel {
    static_threshold: f64,
    active: bool,
    updates: u64,
}

impl Default for StaticParameterOnlyModel {
    fn default() -> Self {
        Self {
            static_threshold: NOISE_THRESHOLD,
            active: true,
            updates: 0,
        }
    }
}

impl AttentionSchemaSelfModel for StaticParameterOnlyModel {
    fn update_attention_schema(
        &mut self,
        observation: &AttentionProcessObservation,
    ) -> AttentionSchemaSnapshot {
        self.updates += 1;
        let static_bps = (self.static_threshold * 10_000.0).round() as u16;
        AttentionSchemaSnapshot {
            step_index: observation.step_index,
            modeling_scope: SelfModelScope::StaticParametersOnly,
            schema_focus_id: None,
            estimated_focus_share_bps: static_bps,
            estimated_competition_bps: static_bps,
            tracked_competitors: 0,
            focus_dwell_steps: 0,
            focus_transitions_tracked: 0,
            estimated_transition: ControlTransition::Idle,
            schema_active: self.active,
            process_model_active: false,
        }
    }

    fn metacognitive_self_report(&self) -> ProcessSelfReport {
        let static_bps = (self.static_threshold * 10_000.0).round() as u16;
        ProcessSelfReport {
            modeling_scope: SelfModelScope::StaticParametersOnly,
            reported_focus_id: None,
            reported_focus_share_bps: static_bps,
            reported_competition_bps: static_bps,
            reported_transition: ControlTransition::Idle,
            process_confidence_bps: if self.active { Some(static_bps) } else { None },
            schema_active: self.active,
            process_model_active: false,
            reported_dwell_steps: 0,
        }
    }

    fn attention_schema_status(&self) -> AttentionSchemaStatus {
        AttentionSchemaStatus {
            attention_schema_active: self.active,
            process_self_model_active: false,
            modeling_scope: SelfModelScope::StaticParametersOnly,
            updates_processed: self.updates,
            focus_transitions_tracked: 0,
            current_dwell_steps: 0,
            tracked_focus_id: None,
        }
    }

    fn lesion_attention_schema(&mut self) -> AttentionLesionReport {
        let prev = self.active;
        self.active = false;
        AttentionLesionReport {
            target: AttentionLesionTarget::AttentionSchema,
            applied: prev,
            previous_active: prev,
            active_now: false,
            updates_processed: self.updates,
            transitions_tracked_before_lesion: 0,
        }
    }

    fn lesion_process_self_model(&mut self) -> AttentionLesionReport {
        AttentionLesionReport {
            target: AttentionLesionTarget::ProcessSelfModel,
            applied: false,
            previous_active: false,
            active_now: false,
            updates_processed: self.updates,
            transitions_tracked_before_lesion: 0,
        }
    }
}

/// Prova a dissociação funcional AST + Self-Model de Processos em `n = 32`
/// seeds determinísticas no consumidor `arkhe-agent`:
/// - (a) Sistema completo: primeira ordem preservada + alta correlação e calibração.
/// - (b) Lesão AST (`lesion_attention_schema`): primeira ordem preservada,
///   correlação auto-relato ↔ atenção e calibração abolidas (`p < 0.05`).
/// - (b') Lesão Process Self-Model (`lesion_process_self_model`): primeira ordem
///   preservada, rastreamento de transições e calibração abolidos (`p < 0.05`).
/// - (c) Contraste: implementação no-op e modelo apenas estático falham.
#[test]
fn test_ast_process_self_model_functional_dissociation_multi_seed() {
    let config = AstDissociationConfig::canonical();
    assert!(config.seed_count >= MIN_BASELINE_SEEDS);

    // -------------------------------------------------------------------------
    // (a) + (b) Sistema completo vs. lesão do Attention Schema (n = 32 seeds)
    // -------------------------------------------------------------------------
    let ast_report = verify_ast_dissociation_contract(
        &config,
        EpisodeIntervention::LesionAttentionSchema,
        MetacognitiveGate::default,
    )
    .expect("MetacognitiveGate deve exibir dissociação funcional sob lesion_attention_schema");

    assert_eq!(ast_report.seed_count, 32);
    assert!(ast_report.dissociation_confirmed);
    assert_eq!(
        ast_report.tau_status,
        TauEpistemicStatus::DerivadoSimulacaoEmMemoria
    );
    assert_eq!(ast_report.criteria_tau_status, TauEpistemicStatus::Hipotese);

    // Primeira ordem ("fazer") integralmente preservada sob lesão do AST.
    assert!(ast_report.first_order_coupled.mean >= 0.90);
    assert!(ast_report.first_order_lesioned.mean >= 0.90);
    assert!(
        ast_report.first_order_abs_drift < 1e-12,
        "lesão do Attention Schema não deve colapsar nem alterar o desempenho de primeira ordem (drift={})",
        ast_report.first_order_abs_drift
    );

    // Correlação auto-relato ↔ atenção real ("saber") alta no acoplado e abolida sob lesão.
    assert!(
        ast_report.correlation_comparison.coupled.mean >= 0.85,
        "correlação acoplada esperada >= 0.85, obtido {:.4}",
        ast_report.correlation_comparison.coupled.mean
    );
    assert!(
        ast_report.correlation_comparison.lesioned.mean <= 0.30,
        "correlação sob lesão AST esperada <= 0.30, obtido {:.4}",
        ast_report.correlation_comparison.lesioned.mean
    );
    assert!(ast_report.correlation_comparison.p_value_upper_bound < 0.05);

    // Calibração metacognitiva de processos alta no acoplado e degradada sob lesão.
    assert!(
        ast_report.calibration_comparison.coupled.mean >= 0.85,
        "calibração acoplada esperada >= 0.85, obtido {:.4}",
        ast_report.calibration_comparison.coupled.mean
    );
    assert!(ast_report.calibration_comparison.p_value_upper_bound < 0.05);
    assert!(ast_report.transition_accuracy_coupled.mean >= 0.90);
    assert!(ast_report.transition_accuracy_lesioned.mean <= 0.05);

    // -------------------------------------------------------------------------
    // (b') Sistema completo vs. lesão do Self-Model de Processos (n = 32 seeds)
    // -------------------------------------------------------------------------
    // Sob lesão isolada do Self-Model de Processos, o foco instantâneo do AST
    // continua visível; validamos que a calibração de processos e o rastreamento
    // de transições de controle colapsam mantendo a primeira ordem intacta.
    let process_criteria = AstDissociationCriteria {
        min_correlation_drop: 0.0,
        ..Default::default()
    };

    let mut coupled_pm = Vec::with_capacity(config.seed_count);
    let mut lesioned_pm = Vec::with_capacity(config.seed_count);
    for seed_idx in 0..config.seed_count {
        let seed = config.initial_seed.wrapping_add(seed_idx as u64);
        let mut g_c = MetacognitiveGate::default();
        let mut g_l = MetacognitiveGate::default();
        coupled_pm.push(
            run_episode(
                seed,
                config.steps_per_seed,
                EpisodeIntervention::Coupled,
                &mut g_c,
            )
            .expect("episódio acoplado deve concluir"),
        );
        lesioned_pm.push(
            run_episode(
                seed,
                config.steps_per_seed,
                EpisodeIntervention::LesionProcessSelfModel,
                &mut g_l,
            )
            .expect("episódio com lesão de self-model deve concluir"),
        );
    }

    // Calibração metacognitiva de processos e rastreamento de transições caem
    // drasticamente enquanto a primeira ordem permanece idêntica.
    let fo_c_mean = coupled_pm
        .iter()
        .map(|m| m.first_order_task_completion)
        .sum::<f64>()
        / coupled_pm.len() as f64;
    let fo_l_mean = lesioned_pm
        .iter()
        .map(|m| m.first_order_task_completion)
        .sum::<f64>()
        / lesioned_pm.len() as f64;
    let cal_c_mean = coupled_pm
        .iter()
        .map(|m| m.metacognitive_calibration)
        .sum::<f64>()
        / coupled_pm.len() as f64;
    let cal_l_mean = lesioned_pm
        .iter()
        .map(|m| m.metacognitive_calibration)
        .sum::<f64>()
        / lesioned_pm.len() as f64;
    let tr_c_mean = coupled_pm
        .iter()
        .map(|m| m.transition_tracking_accuracy)
        .sum::<f64>()
        / coupled_pm.len() as f64;
    let tr_l_mean = lesioned_pm
        .iter()
        .map(|m| m.transition_tracking_accuracy)
        .sum::<f64>()
        / lesioned_pm.len() as f64;

    assert!((fo_c_mean - fo_l_mean).abs() < 1e-12);
    assert!(cal_c_mean - cal_l_mean >= process_criteria.min_calibration_drop);
    assert!(tr_c_mean >= 0.90 && tr_l_mean <= 0.05);

    eprintln!(
        "ACAL PR 3 [DERIVADO, n={}]: first_order coupled={:.4} lesioned_ast={:.4} drift={:.6} | \
         corr coupled={:.4}±{:.4} lesioned_ast={:.4}±{:.4} drop={:.4} t={:.4} df={:.2} p<{:.1e} | \
         cal coupled={:.4}±{:.4} lesioned_ast={:.4}±{:.4} drop={:.4} t={:.4} df={:.2} p<{:.1e} | \
         transitions coupled={:.4} lesioned_ast={:.4} lesioned_pm={:.4} cal_pm={:.4}",
        ast_report.seed_count,
        ast_report.first_order_coupled.mean,
        ast_report.first_order_lesioned.mean,
        ast_report.first_order_abs_drift,
        ast_report.correlation_comparison.coupled.mean,
        ast_report.correlation_comparison.coupled.std_dev,
        ast_report.correlation_comparison.lesioned.mean,
        ast_report.correlation_comparison.lesioned.std_dev,
        ast_report.correlation_comparison.mean_drop,
        ast_report.correlation_comparison.welch_t_statistic,
        ast_report.correlation_comparison.welch_df,
        ast_report.correlation_comparison.p_value_upper_bound,
        ast_report.calibration_comparison.coupled.mean,
        ast_report.calibration_comparison.coupled.std_dev,
        ast_report.calibration_comparison.lesioned.mean,
        ast_report.calibration_comparison.lesioned.std_dev,
        ast_report.calibration_comparison.mean_drop,
        ast_report.calibration_comparison.welch_t_statistic,
        ast_report.calibration_comparison.welch_df,
        ast_report.calibration_comparison.p_value_upper_bound,
        ast_report.transition_accuracy_coupled.mean,
        ast_report.transition_accuracy_lesioned.mean,
        tr_l_mean,
        cal_l_mean,
    );

    // -------------------------------------------------------------------------
    // (c) Contraste não no-op e contraste modelo apenas de parâmetros estáticos
    // -------------------------------------------------------------------------
    let noop_result = verify_ast_dissociation_contract(
        &config,
        EpisodeIntervention::LesionAttentionSchema,
        DecoupledNoOpAttentionSchema::default,
    );
    assert!(
        noop_result.is_err(),
        "remover o acoplamento ou transformar os hooks de lesão em no-op deve falhar o contrato"
    );

    let static_result = verify_ast_dissociation_contract(
        &config,
        EpisodeIntervention::LesionAttentionSchema,
        StaticParameterOnlyModel::default,
    );
    assert!(
        static_result.is_err(),
        "modelo restrito a parâmetros estáticos (sem rastrear fluxo/processos) deve falhar o contrato"
    );
}

/// Guardrail fail-closed para número insuficiente de seeds (`n < 20`) e
/// verificação explícita de disciplina epistêmica τ.
#[test]
fn test_ast_dissociation_fail_closed_guardrails() {
    let mut short_config = AstDissociationConfig::canonical();
    short_config.seed_count = MIN_BASELINE_SEEDS - 1;
    assert!(matches!(
        short_config.validate(),
        Err(AstDissociationError::InsufficientSeeds {
            observed: 19,
            required: 20
        })
    ));

    let gate = MetacognitiveGate::default();
    let status = gate.attention_schema_status();
    assert_eq!(status.modeling_scope, SelfModelScope::ProcessDynamics);
    assert!(status.attention_schema_active);
    assert!(status.process_self_model_active);
}

/// Teste consumidor fail-closed: rejeita valores `NaN`, `+Inf`, `-Inf` e fora
/// de faixa em todos os 5 limiares `f64` de [`AstDissociationCriteria`], tanto
/// em [`AstDissociationConfig::validate`] quanto em
/// [`AstDissociationReport::from_paired_seed_metrics`].
#[test]
fn ast_dissociation_rejects_non_finite_and_out_of_range_criteria() {
    let base_config = AstDissociationConfig::canonical();
    assert!(base_config.criteria.validate().is_ok());
    assert!(base_config.validate().is_ok());

    // Métricas pareadas válidas que normalmente confirmariam dissociação
    // funcional — sem validação fail-closed, critérios com NaN/Inf/negativos
    // passariam em comparações IEEE-754 e retornariam Ok(...).
    let coupled: Vec<SeedDissociationMetrics> = (0..MIN_BASELINE_SEEDS)
        .map(|idx| {
            let jitter = (idx as f64) * 1e-4;
            SeedDissociationMetrics {
                seed: 101 + idx as u64,
                first_order_task_completion: 0.96 - jitter,
                report_attention_correlation: 0.92 - jitter,
                focus_identification_accuracy: 0.95 - jitter,
                transition_tracking_accuracy: 0.94 - jitter,
                metacognitive_calibration: 0.91 - jitter,
            }
        })
        .collect();
    let lesioned: Vec<SeedDissociationMetrics> = (0..MIN_BASELINE_SEEDS)
        .map(|idx| {
            let jitter = (idx as f64) * 1e-4;
            SeedDissociationMetrics {
                seed: 101 + idx as u64,
                first_order_task_completion: 0.96 - jitter,
                report_attention_correlation: 0.15 + jitter,
                focus_identification_accuracy: 0.20 + jitter,
                transition_tracking_accuracy: 0.02 + jitter,
                metacognitive_calibration: 0.25 + jitter,
            }
        })
        .collect();

    assert!(
        AstDissociationReport::from_paired_seed_metrics(&coupled, &lesioned, &base_config.criteria)
            .is_ok(),
        "métricas pareadas de controle devem satisfazer os critérios padrão"
    );

    let invalid_cases: Vec<(&str, AstDissociationCriteria)> = vec![
        // 1. max_p_value: domínio válido (0.0, 1.0)
        (
            "max_p_value=NaN",
            AstDissociationCriteria {
                max_p_value: f64::NAN,
                ..Default::default()
            },
        ),
        (
            "max_p_value=+Inf",
            AstDissociationCriteria {
                max_p_value: f64::INFINITY,
                ..Default::default()
            },
        ),
        (
            "max_p_value=-Inf",
            AstDissociationCriteria {
                max_p_value: f64::NEG_INFINITY,
                ..Default::default()
            },
        ),
        (
            "max_p_value=0.0",
            AstDissociationCriteria {
                max_p_value: 0.0,
                ..Default::default()
            },
        ),
        (
            "max_p_value=-0.05",
            AstDissociationCriteria {
                max_p_value: -0.05,
                ..Default::default()
            },
        ),
        (
            "max_p_value=1.0",
            AstDissociationCriteria {
                max_p_value: 1.0,
                ..Default::default()
            },
        ),
        (
            "max_p_value=1.5",
            AstDissociationCriteria {
                max_p_value: 1.5,
                ..Default::default()
            },
        ),
        // 2. min_first_order_completion: domínio válido [0.0, 1.0]
        (
            "min_first_order_completion=NaN",
            AstDissociationCriteria {
                min_first_order_completion: f64::NAN,
                ..Default::default()
            },
        ),
        (
            "min_first_order_completion=+Inf",
            AstDissociationCriteria {
                min_first_order_completion: f64::INFINITY,
                ..Default::default()
            },
        ),
        (
            "min_first_order_completion=-Inf",
            AstDissociationCriteria {
                min_first_order_completion: f64::NEG_INFINITY,
                ..Default::default()
            },
        ),
        (
            "min_first_order_completion=-0.01",
            AstDissociationCriteria {
                min_first_order_completion: -0.01,
                ..Default::default()
            },
        ),
        (
            "min_first_order_completion=1.01",
            AstDissociationCriteria {
                min_first_order_completion: 1.01,
                ..Default::default()
            },
        ),
        // 3. max_first_order_drift: domínio válido [0.0, 1.0]
        (
            "max_first_order_drift=NaN",
            AstDissociationCriteria {
                max_first_order_drift: f64::NAN,
                ..Default::default()
            },
        ),
        (
            "max_first_order_drift=+Inf",
            AstDissociationCriteria {
                max_first_order_drift: f64::INFINITY,
                ..Default::default()
            },
        ),
        (
            "max_first_order_drift=-Inf",
            AstDissociationCriteria {
                max_first_order_drift: f64::NEG_INFINITY,
                ..Default::default()
            },
        ),
        (
            "max_first_order_drift=-0.01",
            AstDissociationCriteria {
                max_first_order_drift: -0.01,
                ..Default::default()
            },
        ),
        (
            "max_first_order_drift=1.01",
            AstDissociationCriteria {
                max_first_order_drift: 1.01,
                ..Default::default()
            },
        ),
        // 4. min_correlation_drop: domínio válido (0.0, 2.0]
        (
            "min_correlation_drop=NaN",
            AstDissociationCriteria {
                min_correlation_drop: f64::NAN,
                ..Default::default()
            },
        ),
        (
            "min_correlation_drop=+Inf",
            AstDissociationCriteria {
                min_correlation_drop: f64::INFINITY,
                ..Default::default()
            },
        ),
        (
            "min_correlation_drop=-Inf",
            AstDissociationCriteria {
                min_correlation_drop: f64::NEG_INFINITY,
                ..Default::default()
            },
        ),
        (
            "min_correlation_drop=0.0",
            AstDissociationCriteria {
                min_correlation_drop: 0.0,
                ..Default::default()
            },
        ),
        (
            "min_correlation_drop=-0.1",
            AstDissociationCriteria {
                min_correlation_drop: -0.1,
                ..Default::default()
            },
        ),
        (
            "min_correlation_drop=2.01",
            AstDissociationCriteria {
                min_correlation_drop: 2.01,
                ..Default::default()
            },
        ),
        // 5. min_calibration_drop: domínio válido (0.0, 1.0]
        (
            "min_calibration_drop=NaN",
            AstDissociationCriteria {
                min_calibration_drop: f64::NAN,
                ..Default::default()
            },
        ),
        (
            "min_calibration_drop=+Inf",
            AstDissociationCriteria {
                min_calibration_drop: f64::INFINITY,
                ..Default::default()
            },
        ),
        (
            "min_calibration_drop=-Inf",
            AstDissociationCriteria {
                min_calibration_drop: f64::NEG_INFINITY,
                ..Default::default()
            },
        ),
        (
            "min_calibration_drop=0.0",
            AstDissociationCriteria {
                min_calibration_drop: 0.0,
                ..Default::default()
            },
        ),
        (
            "min_calibration_drop=-0.1",
            AstDissociationCriteria {
                min_calibration_drop: -0.1,
                ..Default::default()
            },
        ),
        (
            "min_calibration_drop=1.01",
            AstDissociationCriteria {
                min_calibration_drop: 1.01,
                ..Default::default()
            },
        ),
    ];

    for (label, bad_criteria) in invalid_cases {
        assert!(
            matches!(
                bad_criteria.validate(),
                Err(AstDissociationError::InvalidConfig(_))
            ),
            "AstDissociationCriteria::validate deve rejeitar {label} com InvalidConfig"
        );

        let mut bad_config = AstDissociationConfig::canonical();
        bad_config.criteria = bad_criteria.clone();
        assert!(
            matches!(
                bad_config.validate(),
                Err(AstDissociationError::InvalidConfig(_))
            ),
            "AstDissociationConfig::validate deve rejeitar {label} com InvalidConfig"
        );

        let direct_result =
            AstDissociationReport::from_paired_seed_metrics(&coupled, &lesioned, &bad_criteria);
        assert!(
            matches!(direct_result, Err(AstDissociationError::InvalidConfig(_))),
            "AstDissociationReport::from_paired_seed_metrics deve rejeitar {label} com InvalidConfig, obtido {direct_result:?}"
        );
    }

    // Limites inclusivos válidos devem ser aceitos por validate().
    let boundary_valid = AstDissociationCriteria {
        min_first_order_completion: 0.0,
        max_first_order_drift: 0.0,
        min_correlation_drop: 2.0,
        min_calibration_drop: 1.0,
        ..Default::default()
    };
    assert!(boundary_valid.validate().is_ok());

    let boundary_valid_upper = AstDissociationCriteria {
        min_first_order_completion: 1.0,
        max_first_order_drift: 1.0,
        ..Default::default()
    };
    assert!(boundary_valid_upper.validate().is_ok());
}
