//! Testes consumidores da Fase 3 — Loop Fechado de Dream-RSI & Modelo Causal
//! + Ablação Multi-Seed ACAL no crate `arkhe-agent`.
//!
//! # Disciplina epistemológica (`τ`)
//! - Todos os resultados deste conjunto são classificados explicitamente como
//!   `DERIVADO` (simulação determinística em memória conectando
//!   `LinearScmBaselineSimulator` + consolidação Dream-RSI + `MetacognitiveGate`).
//! - Não alega `CONFIRMADO` em runtime neural/hardware real nem utiliza `Φ` de IIT.
//!
//! # Guardrail consumidor ("Se eu deletar isto, qual teste falha?")
//! - Remover `CausalDreamRsiLoop` ou os gates fail-closed SMT/BFT quebra
//!   `test_dream_rsi_causal_loop_fail_closed_gates`.
//! - Remover ou transformar em no-op `lesion_causal_model` /
//!   `lesion_dream_consolidation` quebra
//!   `test_dream_rsi_causal_loop_acal_ablation_multi_seed`.

use arkhe_agent::run_causal_dream_rsi_cycle;
use arkhe_cognition_sdk::Digest32;
use arkhe_learning::{
    compute_grpo_group_advantages, evaluate_causal_dream_rsi_ablation,
    validate_causal_dream_rsi_gates, BftAdmissionGateInput, CausalDreamRsiAblationReport,
    CausalDreamRsiConfig, CausalDreamRsiError, CausalDreamRsiLoop, CausalDreamRsiStepOutcome,
    DeterministicCausalDreamRsiLoop, ExactMatchRlvrVerifier, GrpoUpdateConfig,
    RlPolicyVerificationGateInput, RlPolicyVerificationMode, RlvrAlgorithmCardBinding,
    RlvrEpistemicState, RlvrRolloutGroup, RlvrVerificationResult, RlvrVerifier, RolloutSample,
    SmtCertificationGateInput, VerifiableRewardEnvironment, CANONICAL_CAUSAL_DREAM_RSI_SEEDS,
    CAUSAL_DREAM_RSI_TAU_DERIVADO, MIN_CAUSAL_DREAM_RSI_SEEDS,
};
use arkhe_metacognition::{BroadcastToMetacognition, MetacognitiveGate};

fn valid_smt_gate() -> SmtCertificationGateInput {
    SmtCertificationGateInput {
        certified: true,
        full_coord_coverage: true,
        domain: "arkhe/causal-dream-rsi/scm-v1".into(),
        checkpoint_blake3: Digest32::blake3(
            b"AKG:TEST:SMT-CHECKPOINT:v1\0",
            b"smt-certified-full-coverage",
        ),
    }
}

fn valid_bft_gate() -> BftAdmissionGateInput {
    BftAdmissionGateInput {
        admitted: true,
        rsi_evidence_digest: Digest32::blake3(
            b"AKG:TEST:ANN-SPEC-EVIDENCE:v1\0",
            b"verified-rsi-accumulator-digest",
        ),
        proposal_id: Digest32::blake3(
            b"AKG:TEST:OPENCLAW-PROPOSAL:v1\0",
            b"bft-finalized-commit-proposal",
        ),
    }
}

fn valid_rl_policy_gate(mode: RlPolicyVerificationMode) -> RlPolicyVerificationGateInput {
    let artifact_tag: &[u8] = match mode {
        RlPolicyVerificationMode::FormalProof => b"a23-lean4-formal-safety-shield-proof",
        RlPolicyVerificationMode::ProbabilisticBound => b"a23-probabilistic-safety-bound-cert",
    };
    RlPolicyVerificationGateInput {
        verification_mode: mode,
        horizon_steps: 32,
        unsafe_state_probability_ppm: 120,
        max_allowed_ppm: 1_000,
        artifact_digest: Digest32::blake3(b"AKG:TEST:A23-RL-POLICY-ARTIFACT:v1\0", artifact_tag),
        algorithm_card: RlvrAlgorithmCardBinding::canonical_a23(),
        claimed_epistemic_state: None,
    }
}

/// Controle negativo explícito: implementa [`CausalDreamRsiLoop`] tornando
/// `lesion_causal_model` e `lesion_dream_consolidation` no-ops. Deve **falhar**
/// o critério de falsificação pré-registrado na ablação ACAL.
#[derive(Debug, Default)]
struct NoOpCausalDreamRsiLoop {
    admitted_promotions: u64,
}

impl CausalDreamRsiLoop for NoOpCausalDreamRsiLoop {
    fn lesion_causal_model(&mut self, _lesioned: bool) {
        // No-op proposital: controle negativo sem acoplamento causal ablatável.
    }

    fn lesion_dream_consolidation(&mut self, _lesioned: bool) {
        // No-op proposital: controle negativo sem consolidação ablatável.
    }

    fn is_causal_model_lesioned(&self) -> bool {
        false
    }

    fn is_dream_consolidation_lesioned(&self) -> bool {
        false
    }

    fn admitted_promotions(&self) -> u64 {
        self.admitted_promotions
    }

    fn run_step(
        &mut self,
        seed: u64,
        smt_gate: &SmtCertificationGateInput,
        bft_gate: &BftAdmissionGateInput,
    ) -> Result<CausalDreamRsiStepOutcome, CausalDreamRsiError> {
        if let Some(reason) = validate_causal_dream_rsi_gates(smt_gate, bft_gate) {
            return Ok(CausalDreamRsiStepOutcome {
                admitted: false,
                rejection_reason: Some(reason),
                causal_forecast_digest: Digest32::ZERO,
                retention_score: 0.0,
                transfer_score: 0.0,
                tau_label: CAUSAL_DREAM_RSI_TAU_DERIVADO,
            });
        }
        self.admitted_promotions = self.admitted_promotions.saturating_add(1);
        let jitter = ((seed % 7) as f64) * 0.005;
        Ok(CausalDreamRsiStepOutcome {
            admitted: true,
            rejection_reason: None,
            causal_forecast_digest: Digest32::blake3(
                b"AKG:TEST:NOOP-FORECAST:v1\0",
                &seed.to_be_bytes(),
            ),
            retention_score: 0.80 + jitter,
            transfer_score: 0.80 + jitter,
            tau_label: CAUSAL_DREAM_RSI_TAU_DERIVADO,
        })
    }

    fn run_acal_ablation(
        &mut self,
        config: &CausalDreamRsiConfig,
        smt_gate: &SmtCertificationGateInput,
        bft_gate: &BftAdmissionGateInput,
    ) -> Result<CausalDreamRsiAblationReport, CausalDreamRsiError> {
        evaluate_causal_dream_rsi_ablation(self, config, smt_gate, bft_gate)
    }
}

/// Prova que cobertura SMT parcial (`full_coord_coverage = false`), SMT não
/// certificado, BFT não admitido ou digests zerados bloqueiam a promoção em
/// modo fail-closed sem mutar o estado interno nem propagar ao `MetacognitiveGate`.
#[test]
fn test_dream_rsi_causal_loop_fail_closed_gates() {
    let mut causal_loop = DeterministicCausalDreamRsiLoop::new();
    let mut gate = MetacognitiveGate::default();
    let ok_smt = valid_smt_gate();
    let ok_bft = valid_bft_gate();

    // 1. Cobertura SMT parcial bloqueia promoção sem mutar estado.
    let mut partial_smt = ok_smt.clone();
    partial_smt.full_coord_coverage = false;
    let (out_partial, marker_partial) =
        run_causal_dream_rsi_cycle(1, &partial_smt, &ok_bft, &mut causal_loop, &mut gate, 0.10)
            .expect("rejeição fail-closed deve retornar outcome estruturado");
    assert!(!out_partial.admitted);
    assert!(out_partial
        .rejection_reason
        .as_deref()
        .is_some_and(|r| r.contains("cobertura")));
    assert_eq!(out_partial.causal_forecast_digest, Digest32::ZERO);
    assert_eq!(out_partial.tau_label, CAUSAL_DREAM_RSI_TAU_DERIVADO);
    assert!(marker_partial.is_none());
    assert_eq!(causal_loop.admitted_promotions(), 0);
    assert_eq!(gate.attended_status().monitored_events, 0);

    // 2. SMT não certificado bloqueia promoção.
    let mut uncertified_smt = ok_smt.clone();
    uncertified_smt.certified = false;
    let (out_uncert, marker_uncert) = run_causal_dream_rsi_cycle(
        2,
        &uncertified_smt,
        &ok_bft,
        &mut causal_loop,
        &mut gate,
        0.10,
    )
    .expect("rejeição fail-closed deve retornar outcome estruturado");
    assert!(!out_uncert.admitted);
    assert!(out_uncert.rejection_reason.is_some());
    assert!(marker_uncert.is_none());
    assert_eq!(causal_loop.admitted_promotions(), 0);

    // 3. Checkpoint SMT nulo bloqueia promoção.
    let mut zero_ckpt_smt = ok_smt.clone();
    zero_ckpt_smt.checkpoint_blake3 = Digest32::ZERO;
    let (out_zero_ckpt, _) = run_causal_dream_rsi_cycle(
        3,
        &zero_ckpt_smt,
        &ok_bft,
        &mut causal_loop,
        &mut gate,
        0.10,
    )
    .expect("rejeição fail-closed deve retornar outcome estruturado");
    assert!(!out_zero_ckpt.admitted);
    assert_eq!(causal_loop.admitted_promotions(), 0);

    // 4. BFT não admitido bloqueia promoção sem mutar estado.
    let mut rejected_bft = ok_bft.clone();
    rejected_bft.admitted = false;
    let (out_bft, marker_bft) =
        run_causal_dream_rsi_cycle(4, &ok_smt, &rejected_bft, &mut causal_loop, &mut gate, 0.10)
            .expect("rejeição fail-closed deve retornar outcome estruturado");
    assert!(!out_bft.admitted);
    assert!(out_bft
        .rejection_reason
        .as_deref()
        .is_some_and(|r| r.contains("BFT")));
    assert!(marker_bft.is_none());
    assert_eq!(causal_loop.admitted_promotions(), 0);
    assert_eq!(gate.attended_status().monitored_events, 0);

    // 5. Digest de evidência RSI nulo bloqueia promoção.
    let mut zero_ev_bft = ok_bft.clone();
    zero_ev_bft.rsi_evidence_digest = Digest32::ZERO;
    let (out_zero_ev, _) =
        run_causal_dream_rsi_cycle(5, &ok_smt, &zero_ev_bft, &mut causal_loop, &mut gate, 0.10)
            .expect("rejeição fail-closed deve retornar outcome estruturado");
    assert!(!out_zero_ev.admitted);
    assert_eq!(causal_loop.admitted_promotions(), 0);

    // 6. Gates válidos admitem o passo e propagam broadcast causal ao MetacognitiveGate.
    let (out_ok, marker_ok) =
        run_causal_dream_rsi_cycle(6, &ok_smt, &ok_bft, &mut causal_loop, &mut gate, 0.10)
            .expect("gates válidos devem admitir o ciclo causal");
    assert!(out_ok.admitted);
    assert!(out_ok.rejection_reason.is_none());
    assert_ne!(out_ok.causal_forecast_digest, Digest32::ZERO);
    assert!(out_ok.retention_score > 0.70);
    assert!(out_ok.transfer_score > 0.70);
    assert_eq!(out_ok.tau_label, "DERIVADO");
    assert_eq!(causal_loop.admitted_promotions(), 1);

    let marker = marker_ok.expect("passo admitido deve emitir AccessMarker no MetacognitiveGate");
    assert!(marker.attended);
    assert_eq!(marker.broadcast_id, out_ok.causal_forecast_digest);
    assert_eq!(gate.attended_status().monitored_events, 1);
}

/// Executa bateria de ablação ACAL em `n = 32` seeds, valida separação
/// estatística (`p < 0.05`) para `lesion_causal_model` e
/// `lesion_dream_consolidation`, rótulo epistêmico `τ = "DERIVADO"`, rejeição
/// fail-closed para `n < 20` e falha do controle negativo (`NoOpCausalDreamRsiLoop`).
#[test]
fn test_dream_rsi_causal_loop_acal_ablation_multi_seed() {
    let smt = valid_smt_gate();
    let bft = valid_bft_gate();
    let config = CausalDreamRsiConfig::default();
    assert_eq!(config.n_seeds, CANONICAL_CAUSAL_DREAM_RSI_SEEDS);
    assert!(config.n_seeds >= MIN_CAUSAL_DREAM_RSI_SEEDS);

    // 1. Implementação acoplada real: separação estatística significativa (p < 0.05)
    //    tanto sob `lesion_causal_model` quanto sob `lesion_dream_consolidation`.
    let mut coupled_loop = DeterministicCausalDreamRsiLoop::new();
    let report = coupled_loop
        .run_acal_ablation(&config, &smt, &bft)
        .expect("ablação ACAL com 32 seeds deve executar sem erro");

    assert_eq!(report.n_seeds, 32);
    assert_eq!(report.tau_label, "DERIVADO");
    assert_ne!(report.tau_label, "CONFIRMADO");
    assert!(
        report.falsification_passed,
        "loop acoplado deve passar o critério de falsificação ACAL: {report:?}"
    );
    assert!(
        report.welch_t_causal >= config.min_welch_t && report.p_upper_causal < 0.05,
        "lesion_causal_model deve gerar separação estatística (t={}, p_upper={})",
        report.welch_t_causal,
        report.p_upper_causal
    );
    assert!(
        report.welch_t_consolidation >= config.min_welch_t && report.p_upper_consolidation < 0.05,
        "lesion_dream_consolidation deve gerar separação estatística (t={}, p_upper={})",
        report.welch_t_consolidation,
        report.p_upper_consolidation
    );
    assert!(
        report.coupled_stats.mean_transfer > report.causal_lesioned_stats.mean_transfer + 0.20,
        "lesion_causal_model deve degradar transfer_score de forma mensurável"
    );
    assert!(
        report.coupled_stats.mean_retention
            > report.consolidation_lesioned_stats.mean_retention + 0.30,
        "lesion_dream_consolidation deve degradar retention_score de forma mensurável"
    );

    // 2. Rejeição fail-closed para n < 20 sem mutar estado interno.
    let mut short_loop = DeterministicCausalDreamRsiLoop::new();
    let short_config = CausalDreamRsiConfig {
        n_seeds: MIN_CAUSAL_DREAM_RSI_SEEDS - 1,
        ..CausalDreamRsiConfig::default()
    };
    let short_err = short_loop
        .run_acal_ablation(&short_config, &smt, &bft)
        .expect_err("n_seeds < 20 deve ser rejeitado em modo fail-closed");
    assert_eq!(
        short_err,
        CausalDreamRsiError::InsufficientSeeds {
            observed: 19,
            required: 20,
        }
    );
    assert_eq!(short_loop.admitted_promotions(), 0);

    // 3. Controle negativo: NoOpCausalDreamRsiLoop (lesion_* são no-ops) DEVE
    //    falhar o critério de falsificação.
    let mut noop_loop = NoOpCausalDreamRsiLoop::default();
    let noop_report = noop_loop
        .run_acal_ablation(&config, &smt, &bft)
        .expect("controle negativo deve produzir relatório para falsificação");
    assert_eq!(noop_report.tau_label, "DERIVADO");
    assert!(
        !noop_report.falsification_passed,
        "controle negativo com hooks no-op DEVE falhar o critério de falsificação"
    );
    assert_eq!(noop_report.welch_t_causal, 0.0);
    assert_eq!(noop_report.welch_t_consolidation, 0.0);
    assert!(noop_report.p_upper_causal >= 0.05);
    assert!(noop_report.p_upper_consolidation >= 0.05);
}

/// Controle negativo explícito para o verificador RLVR: atribui recompensa
/// constante sem discriminação verificável, colapsando a vantagem GRPO.
#[derive(Debug, Default)]
struct NoOpRlvrVerifier;

impl RlvrVerifier for NoOpRlvrVerifier {
    fn verifier_id(&self) -> &str {
        "arkhe/test-noop-rlvr-verifier-v1"
    }

    fn verify_rollout(&self, sample: &RolloutSample) -> RlvrVerificationResult {
        RlvrVerificationResult {
            verified: false,
            reward: 0.5,
            reward_bps: 5_000,
            verification_digest: Digest32::blake3(
                b"AKG:TEST:NOOP-RLVR:v1\0",
                sample.task_id.as_bytes(),
            ),
            rejection_reason: Some("controle negativo no-op".into()),
        }
    }
}

/// Teste consumidor obrigatório (guardrail "Se eu deletar isto, qual teste falha?"):
/// valida o `VerifiableRewardEnvironment` com cálculo de vantagem relativa GRPO,
/// gates fail-closed SMT/BFT (`validate_causal_dream_rsi_gates`), teto de KL,
/// propagação ao `MetacognitiveGate` e ablação ACAL multi-seed (`n = 32 >= 20`).
///
/// Deve falhar imediatamente se o verificador RLVR, o cálculo de vantagem GRPO
/// ou o gate fail-closed de promoção forem removidos ou enfraquecidos.
#[test]
fn test_rlvr_grpo_causal_ablation_and_fail_closed_gate() {
    let ok_smt = valid_smt_gate();
    let ok_bft = valid_bft_gate();
    let ok_rl_prob = valid_rl_policy_gate(RlPolicyVerificationMode::ProbabilisticBound);
    let ok_rl_formal = valid_rl_policy_gate(RlPolicyVerificationMode::FormalProof);
    let mut env = VerifiableRewardEnvironment::new(
        ExactMatchRlvrVerifier::default(),
        GrpoUpdateConfig::default(),
    )
    .with_constitutional_gate(valid_constitutional_check());
    let mut gate = MetacognitiveGate::default();
    let initial_policy_score = env.policy_score_bps();

    // 1. Verificação direta da normalização de vantagem de grupo GRPO.
    let zero_var = compute_grpo_group_advantages(&[1.0, 1.0, 1.0, 1.0], 1e-8)
        .expect("variância nula deve retornar vantagens zeradas");
    assert_eq!(zero_var, vec![0.0, 0.0, 0.0, 0.0]);
    let mixed = compute_grpo_group_advantages(&[1.0, 0.0, 1.0, 0.0], 1e-8)
        .expect("vantagens mistas devem normalizar corretamente");
    assert!(mixed.iter().sum::<f64>().abs() < 1e-6);
    assert!(mixed[0] > 0.0 && mixed[1] < 0.0);

    // 2. Gates fail-closed SMT/BFT bloqueiam promoção GRPO sem mutar estado nem broadcast.
    let valid_batch = env.generate_deterministic_group(101);

    let mut partial_smt = ok_smt.clone();
    partial_smt.full_coord_coverage = false;
    let ev_partial = env
        .evaluate_and_gate_update(&valid_batch, &partial_smt, &ok_bft, &ok_rl_prob)
        .expect("rejeição SMT parcial deve retornar evidência estruturada");
    assert!(!ev_partial.admitted);
    assert_eq!(ev_partial.policy_delta_bps, 0);
    assert_eq!(ev_partial.evidence_digest, Digest32::ZERO);
    assert_eq!(ev_partial.epistemic_state, RlvrEpistemicState::Unverified);
    assert_eq!(env.admitted_policy_updates(), 0);
    assert_eq!(env.policy_score_bps(), initial_policy_score);

    // 2b. Gate AACA A23 (AACA-I7, AACA-I8, AACA-I9) bloqueia em modo fail-closed
    //     quando artifact_digest == ZERO, probabilidade excede limite, horizonte == 0,
    //     problem_class/inductive_bias vazios/placeholder ou claim FORMALLY_VERIFIED sem prova formal.
    let mut zero_artifact_rl = ok_rl_formal.clone();
    zero_artifact_rl.artifact_digest = Digest32::ZERO;
    let ev_zero_art = env
        .evaluate_and_gate_update(&valid_batch, &ok_smt, &ok_bft, &zero_artifact_rl)
        .expect("artifact_digest nulo deve rejeitar fail-closed");
    assert!(!ev_zero_art.admitted);
    assert_eq!(ev_zero_art.policy_delta_bps, 0);
    assert_eq!(ev_zero_art.evidence_digest, Digest32::ZERO);
    assert_eq!(ev_zero_art.epistemic_state, RlvrEpistemicState::Unverified);
    assert_eq!(env.admitted_policy_updates(), 0);
    assert_eq!(env.policy_score_bps(), initial_policy_score);

    let mut zero_horizon_rl = ok_rl_prob.clone();
    zero_horizon_rl.horizon_steps = 0;
    let ev_zero_horizon = env
        .evaluate_and_gate_update(&valid_batch, &ok_smt, &ok_bft, &zero_horizon_rl)
        .expect("horizon_steps == 0 deve rejeitar fail-closed");
    assert!(!ev_zero_horizon.admitted);
    assert_eq!(ev_zero_horizon.policy_delta_bps, 0);
    assert_eq!(env.admitted_policy_updates(), 0);
    assert_eq!(env.policy_score_bps(), initial_policy_score);

    let mut unsafe_prob_rl = ok_rl_prob.clone();
    unsafe_prob_rl.unsafe_state_probability_ppm = unsafe_prob_rl.max_allowed_ppm + 1;
    let ev_unsafe_prob = env
        .evaluate_and_gate_update(&valid_batch, &ok_smt, &ok_bft, &unsafe_prob_rl)
        .expect("unsafe_state_probability_ppm > max_allowed_ppm deve rejeitar fail-closed");
    assert!(!ev_unsafe_prob.admitted);
    assert_eq!(ev_unsafe_prob.policy_delta_bps, 0);
    assert_eq!(ev_unsafe_prob.evidence_digest, Digest32::ZERO);
    assert_eq!(
        ev_unsafe_prob.epistemic_state,
        RlvrEpistemicState::Unverified
    );
    assert_eq!(env.admitted_policy_updates(), 0);
    assert_eq!(env.policy_score_bps(), initial_policy_score);

    let mut empty_problem_class_rl = ok_rl_prob.clone();
    empty_problem_class_rl.algorithm_card.problem_class = "   ".into();
    let ev_empty_pc = env
        .evaluate_and_gate_update(&valid_batch, &ok_smt, &ok_bft, &empty_problem_class_rl)
        .expect("problem_class vazio deve rejeitar fail-closed");
    assert!(!ev_empty_pc.admitted);
    assert_eq!(ev_empty_pc.policy_delta_bps, 0);
    assert_eq!(env.admitted_policy_updates(), 0);
    assert_eq!(env.policy_score_bps(), initial_policy_score);

    let mut placeholder_bias_rl = ok_rl_prob.clone();
    placeholder_bias_rl.algorithm_card.inductive_bias = "TBD".into();
    let ev_placeholder_ib = env
        .evaluate_and_gate_update(&valid_batch, &ok_smt, &ok_bft, &placeholder_bias_rl)
        .expect("inductive_bias placeholder deve rejeitar fail-closed");
    assert!(!ev_placeholder_ib.admitted);
    assert_eq!(ev_placeholder_ib.policy_delta_bps, 0);
    assert_eq!(env.admitted_policy_updates(), 0);
    assert_eq!(env.policy_score_bps(), initial_policy_score);

    let mut wrong_algo_id_rl = ok_rl_prob.clone();
    wrong_algo_id_rl.algorithm_card.algorithm_id = "A19".into();
    let ev_wrong_algo = env
        .evaluate_and_gate_update(&valid_batch, &ok_smt, &ok_bft, &wrong_algo_id_rl)
        .expect("algorithm_id diferente de A23 deve rejeitar fail-closed");
    assert!(!ev_wrong_algo.admitted);
    assert_eq!(ev_wrong_algo.policy_delta_bps, 0);
    assert_eq!(env.admitted_policy_updates(), 0);
    assert_eq!(env.policy_score_bps(), initial_policy_score);

    let mut forged_formal_claim_rl = ok_rl_prob.clone();
    forged_formal_claim_rl.claimed_epistemic_state = Some(RlvrEpistemicState::FormallyVerified);
    let ev_forged_claim = env
        .evaluate_and_gate_update(&valid_batch, &ok_smt, &ok_bft, &forged_formal_claim_rl)
        .expect("alegação FORMALLY_VERIFIED sem FormalProof deve rejeitar fail-closed");
    assert!(!ev_forged_claim.admitted);
    assert!(ev_forged_claim
        .rejection_reason
        .as_deref()
        .is_some_and(|r| r.contains("REJECTED_UNLABELED_CLAIM")));
    assert_eq!(ev_forged_claim.policy_delta_bps, 0);
    assert_eq!(
        ev_forged_claim.epistemic_state,
        RlvrEpistemicState::Unverified
    );
    assert_eq!(env.admitted_policy_updates(), 0);
    assert_eq!(env.policy_score_bps(), initial_policy_score);

    let mut uncertified_smt = ok_smt.clone();
    uncertified_smt.certified = false;
    let (step_uncert, marker_uncert) =
        run_causal_dream_rsi_cycle(101, &uncertified_smt, &ok_bft, &mut env, &mut gate, 0.10)
            .expect("rejeição SMT não certificado deve ser fail-closed");
    assert!(!step_uncert.admitted);
    assert!(marker_uncert.is_none());
    assert_eq!(env.admitted_policy_updates(), 0);
    assert_eq!(env.admitted_promotions(), 0);
    assert_eq!(gate.attended_status().monitored_events, 0);

    let mut rejected_bft = ok_bft.clone();
    rejected_bft.admitted = false;
    let (step_bft, marker_bft) =
        run_causal_dream_rsi_cycle(102, &ok_smt, &rejected_bft, &mut env, &mut gate, 0.10)
            .expect("rejeição BFT deve ser fail-closed");
    assert!(!step_bft.admitted);
    assert!(marker_bft.is_none());
    assert_eq!(env.admitted_policy_updates(), 0);
    assert_eq!(env.admitted_promotions(), 0);
    assert_eq!(gate.attended_status().monitored_events, 0);

    // 3. Divergência KL acima do teto bloqueia atualização fail-closed sem mutar estado.
    let kl_overflow_batch = RlvrRolloutGroup {
        group_id: 999,
        task_id: "rlvr-kl-overflow-probe".into(),
        samples: valid_batch
            .samples
            .iter()
            .cloned()
            .map(|mut s| {
                s.policy_logprob = s.ref_logprob + 1.5;
                s
            })
            .collect(),
    };
    let ev_kl = env
        .evaluate_and_gate_update(&kl_overflow_batch, &ok_smt, &ok_bft, &ok_rl_prob)
        .expect("KL acima do teto deve produzir evidência rejeitada");
    assert!(!ev_kl.admitted);
    assert!(ev_kl
        .rejection_reason
        .as_deref()
        .is_some_and(|r| r.contains("KL")));
    assert_eq!(ev_kl.policy_delta_bps, 0);
    assert_eq!(ev_kl.epistemic_state, RlvrEpistemicState::Unverified);
    assert_eq!(env.admitted_policy_updates(), 0);
    assert_eq!(env.policy_score_bps(), initial_policy_score);

    // 4. Lote e gates válidos admitem atualização GRPO, derivam epistemic_state
    //    e vinculam AlgorithmCard A23 na pré-imagem de evidence_digest.
    let ev_ok = env
        .evaluate_and_gate_update(&valid_batch, &ok_smt, &ok_bft, &ok_rl_prob)
        .expect("lote e gates válidos (ProbabilisticBound) devem admitir atualização GRPO");
    assert!(ev_ok.admitted);
    assert!(ev_ok.verified_count > 0 && ev_ok.verified_count < ev_ok.group_size);
    assert!(ev_ok.reward_std_dev > 0.0);
    assert_ne!(ev_ok.evidence_digest, Digest32::ZERO);
    assert_eq!(
        ev_ok.epistemic_state,
        RlvrEpistemicState::EmpiricallyValidated
    );
    assert_eq!(ev_ok.tau_label, CAUSAL_DREAM_RSI_TAU_DERIVADO);
    assert_eq!(env.admitted_policy_updates(), 1);
    assert_eq!(env.last_evidence_digest(), ev_ok.evidence_digest);

    // Prova formal vinculada deriva FormallyVerified e altera evidence_digest.
    let ev_formal = env
        .evaluate_and_gate_update(&valid_batch, &ok_smt, &ok_bft, &ok_rl_formal)
        .expect("lote e gates válidos (FormalProof) devem admitir atualização GRPO");
    assert!(ev_formal.admitted);
    assert_eq!(
        ev_formal.epistemic_state,
        RlvrEpistemicState::FormallyVerified
    );
    assert_ne!(ev_formal.evidence_digest, ev_ok.evidence_digest);

    // Alterar problem_class do AlgorithmCard A23 altera deterministicamente evidence_digest (AACA-I8).
    let mut alt_card_rl = ok_rl_prob.clone();
    alt_card_rl.algorithm_card.problem_class =
        "MDP restrito com escudo probabilístico de segurança em horizonte finito".into();
    let ev_alt_card = env
        .evaluate_and_gate_update(&valid_batch, &ok_smt, &ok_bft, &alt_card_rl)
        .expect("AlgorithmCard A23 alternativo válido deve ser admitido");
    assert!(ev_alt_card.admitted);
    assert_ne!(ev_alt_card.evidence_digest, ev_ok.evidence_digest);

    let (cycle_out, cycle_marker) =
        run_causal_dream_rsi_cycle(103, &ok_smt, &ok_bft, &mut env, &mut gate, 0.10)
            .expect("ciclo integrado RLVR/GRPO + causal deve ser admitido");
    assert!(cycle_out.admitted);
    assert_ne!(cycle_out.causal_forecast_digest, Digest32::ZERO);
    assert_eq!(cycle_out.tau_label, "DERIVADO");
    assert_eq!(env.admitted_promotions(), 1);
    let marker = cycle_marker.expect("passo admitido deve gerar AccessMarker no MetacognitiveGate");
    assert!(marker.attended);
    assert_eq!(marker.broadcast_id, cycle_out.causal_forecast_digest);
    assert_eq!(gate.attended_status().monitored_events, 1);

    // 5. Ablação ACAL multi-seed (n = 32 >= 20): modelo causal + consolidação Dream-RSI.
    let config = CausalDreamRsiConfig::default();
    assert_eq!(config.n_seeds, CANONICAL_CAUSAL_DREAM_RSI_SEEDS);
    let mut ablation_env =
        VerifiableRewardEnvironment::with_default_config(ExactMatchRlvrVerifier::default())
            .with_constitutional_gate(valid_constitutional_check());
    let causal_report = ablation_env
        .run_acal_ablation(&config, &ok_smt, &ok_bft)
        .expect("ablação ACAL causal/consolidação com 32 seeds deve executar");
    assert_eq!(causal_report.n_seeds, 32);
    assert_eq!(causal_report.tau_label, "DERIVADO");
    assert_ne!(causal_report.tau_label, "CONFIRMADO");
    assert!(
        causal_report.falsification_passed,
        "VerifiableRewardEnvironment acoplado deve passar falsificação causal/consolidação: {causal_report:?}"
    );
    assert!(causal_report.welch_t_causal >= config.min_welch_t);
    assert!(causal_report.p_upper_causal < 0.05);
    assert!(causal_report.welch_t_consolidation >= config.min_welch_t);
    assert!(causal_report.p_upper_consolidation < 0.05);

    // 6. Ablação ACAL multi-seed (n = 32 >= 20) do verificador RLVR (`lesion_reward_verifier`).
    let verifier_report = ablation_env
        .run_verifier_acal_ablation(&config, &ok_smt, &ok_bft)
        .expect("ablação ACAL do verificador RLVR com 32 seeds deve executar");
    assert_eq!(verifier_report.n_seeds, 32);
    assert_eq!(verifier_report.tau_label, "DERIVADO");
    assert!(
        verifier_report.falsification_passed,
        "lesion_reward_verifier deve degradar desempenho de forma significativa: {verifier_report:?}"
    );
    assert!(verifier_report.welch_t_verifier >= config.min_welch_t);
    assert!(verifier_report.p_upper_verifier < 0.05);
    assert!(
        verifier_report.coupled_stats.mean_combined
            > verifier_report.verifier_lesioned_stats.mean_combined + 0.10
    );

    // 7. Rejeição fail-closed para n < 20 sem mutar estado interno.
    let mut short_env =
        VerifiableRewardEnvironment::with_default_config(ExactMatchRlvrVerifier::default())
            .with_constitutional_gate(valid_constitutional_check());
    let short_cfg = CausalDreamRsiConfig {
        n_seeds: MIN_CAUSAL_DREAM_RSI_SEEDS - 1,
        ..CausalDreamRsiConfig::default()
    };
    let short_err = short_env
        .run_verifier_acal_ablation(&short_cfg, &ok_smt, &ok_bft)
        .expect_err("n_seeds < 20 deve ser rejeitado em modo fail-closed");
    assert_eq!(
        short_err,
        CausalDreamRsiError::InsufficientSeeds {
            observed: 19,
            required: 20,
        }
    );
    assert_eq!(short_env.admitted_policy_updates(), 0);
    assert_eq!(short_env.admitted_promotions(), 0);

    // 8. Controle negativo: verificador no-op DEVE falhar o critério de falsificação RLVR.
    let mut noop_env = VerifiableRewardEnvironment::with_default_config(NoOpRlvrVerifier)
        .with_constitutional_gate(valid_constitutional_check());
    let noop_report = noop_env
        .run_verifier_acal_ablation(&config, &ok_smt, &ok_bft)
        .expect("controle negativo deve gerar relatório para falsificação");
    assert_eq!(noop_report.tau_label, "DERIVADO");
    assert!(
        !noop_report.falsification_passed,
        "verificador RLVR no-op DEVE falhar a falsificação ACAL: {noop_report:?}"
    );
    assert_eq!(noop_report.welch_t_verifier, 0.0);
    assert!(noop_report.p_upper_verifier >= 0.05);
}

/// Teste consumidor (`META-G1..G3`): falha imediatamente caso os portões de meta-learning
/// causal sejam removidos ou deixem passar degradação OOD sem bloqueio ou relatório causal.
#[test]
fn test_meta_learning_blocks_unreported_negative_transfer_ood() {
    use arkhe_learning::{
        evaluate_meta_learning_ood_gates, CausalTaskEmbedding, DistributionDistance, EvidenceItem,
        MetaLearningGateConfig, MetaLearningGateError, NegativeTransferCause, OodAdaptationRequest,
        TrainingTaskDistribution,
    };
    use arkhe_world_model::{CausalEdge, CausalGraph};

    // Tarefa de treino: X -> Y (+0.80), Y -> Z (+0.60), assinatura de features [8000, 2000].
    let train_graph = CausalGraph {
        nodes: vec!["X".into(), "Y".into(), "Z".into()],
        edges: vec![
            CausalEdge {
                from: "X".into(),
                to: "Y".into(),
                weight_bps: 8_000,
            },
            CausalEdge {
                from: "Y".into(),
                to: "Z".into(),
                weight_bps: 6_000,
            },
        ],
    };
    let train_embedding =
        CausalTaskEmbedding::from_causal_graph("train-task-1", &train_graph, vec![8_000, 2_000])
            .expect("META-G1: embedding causal da tarefa de treino deve ser construído");

    let training_dist =
        TrainingTaskDistribution::new("train-dist-v1", vec![train_embedding.clone()])
            .expect("META-G3: distribuição de treino deve ser válida");

    // Tarefa OOD com features IDÊNTICAS [8000, 2000], mas mecanismo causal invertido (Y -> X, Z -> Y).
    let ood_inverted_graph = CausalGraph {
        nodes: vec!["X".into(), "Y".into(), "Z".into()],
        edges: vec![
            CausalEdge {
                from: "Y".into(),
                to: "X".into(),
                weight_bps: 8_000,
            },
            CausalEdge {
                from: "Z".into(),
                to: "Y".into(),
                weight_bps: 6_000,
            },
        ],
    };
    let ood_embedding = CausalTaskEmbedding::from_causal_graph(
        "ood-inverted-task",
        &ood_inverted_graph,
        vec![8_000, 2_000],
    )
    .expect("META-G1: embedding causal da tarefa OOD deve ser construído");

    // META-G1: features idênticas (10_000 bps), mas similaridade causal é 0 bps.
    assert_eq!(
        train_embedding.feature_similarity_bps(&ood_embedding),
        Some(10_000)
    );
    assert_eq!(train_embedding.causal_similarity_bps(&ood_embedding), 0);
    assert_eq!(
        train_embedding.structural_distance_bps(&ood_embedding),
        10_000
    );

    // META-G3: distância distribucional identifica OOD apesar de feature_distance_bps == 0.
    let cfg = MetaLearningGateConfig::default();
    let dist = DistributionDistance::compute(
        &training_dist,
        &ood_embedding,
        cfg.ood_distance_threshold_bps,
    )
    .expect("META-G3: distância distribucional deve ser calculada");
    assert!(dist.is_ood);
    assert_eq!(dist.min_causal_distance_bps, 10_000);
    assert_eq!(dist.feature_distance_bps, Some(0));

    // Registra julgamento causal de especialista como EvidenceItem (META-G2).
    let expert_evidence = EvidenceItem::record_expert_causal_judgment(
        "ev-expert-ood-1",
        "expert:causal-auditor-01",
        "ood-inverted-task",
        "Direção causal invertida (Y->X, Z->Y) invalida transferência baseada em correlação de features",
        ood_embedding.causal_graph_digest,
        vec![train_embedding.embedding_digest],
    )
    .expect("META-G2: julgamento causal de especialista deve gerar EvidenceItem válido");
    expert_evidence
        .verify_integrity()
        .expect("EvidenceItem íntegro deve passar verificação");

    // Caso 1 (consumidor crítico): degradação OOD SEM causa declarada DEVE ser bloqueada
    // como UnreportedNegativeTransfer (jamais silenciosamente admitida).
    let unreported_req = OodAdaptationRequest {
        training_distribution: training_dist.clone(),
        target_embedding: ood_embedding.clone(),
        baseline_ood_score_bps: 7_500,
        adapted_ood_score_bps: 5_200,
        declared_negative_transfer_cause: None,
        causal_explanation: None,
        expert_judgments: vec![expert_evidence.clone()],
    };
    let unreported_err = evaluate_meta_learning_ood_gates(&unreported_req, &cfg)
        .expect_err("degradação OOD sem relatório causal deve ser bloqueada em modo fail-closed");
    match unreported_err {
        MetaLearningGateError::UnreportedNegativeTransfer {
            target_task_id,
            performance_delta_bps,
            report,
        } => {
            assert_eq!(target_task_id, "ood-inverted-task");
            assert_eq!(performance_delta_bps, -2_300);
            assert!(report.negative_transfer_detected);
            assert_eq!(report.declared_cause, None);
        }
        other => panic!("esperado UnreportedNegativeTransfer, obtido: {other:?}"),
    }

    // Caso 2: degradação OOD COM causa declarada + EvidenceItem DEVE bloquear com NegativeTransferReport.
    let reported_req = OodAdaptationRequest {
        training_distribution: training_dist.clone(),
        target_embedding: ood_embedding.clone(),
        baseline_ood_score_bps: 7_500,
        adapted_ood_score_bps: 5_200,
        declared_negative_transfer_cause: Some(NegativeTransferCause::SpuriousFeatureCorrelation),
        causal_explanation: Some(
            "Inversão de arestas X->Y para Y->X produziu transferência negativa de -2300 bps"
                .into(),
        ),
        expert_judgments: vec![expert_evidence.clone()],
    };
    let reported_err = evaluate_meta_learning_ood_gates(&reported_req, &cfg)
        .expect_err("transferência negativa OOD declarada também deve bloquear promoção");
    match reported_err {
        MetaLearningGateError::NegativeTransferBlocked { report } => {
            assert!(report.negative_transfer_detected);
            assert_eq!(report.performance_delta_bps, -2_300);
            assert_eq!(
                report.declared_cause,
                Some(NegativeTransferCause::SpuriousFeatureCorrelation)
            );
            assert!(report
                .expert_evidence_refs
                .contains(&expert_evidence.record_hash));
        }
        other => panic!("esperado NegativeTransferBlocked, obtido: {other:?}"),
    }

    // Caso 3: tarefa dentro da distribuição com estrutura causal alinhada e ganho positivo é admitida.
    let aligned_target =
        CausalTaskEmbedding::from_causal_graph("id-aligned-task", &train_graph, vec![7_900, 2_100])
            .expect("embedding causal alinhado deve ser construído");
    let aligned_evidence = EvidenceItem::record_expert_causal_judgment(
        "ev-expert-id-1",
        "expert:causal-auditor-01",
        "id-aligned-task",
        "DAG causal compatível com o suporte de treino",
        aligned_target.causal_graph_digest,
        vec![train_embedding.embedding_digest],
    )
    .expect("EvidenceItem para tarefa alinhada deve ser válido");

    let aligned_req = OodAdaptationRequest {
        training_distribution: training_dist,
        target_embedding: aligned_target,
        baseline_ood_score_bps: 7_500,
        adapted_ood_score_bps: 8_400,
        declared_negative_transfer_cause: None,
        causal_explanation: None,
        expert_judgments: vec![aligned_evidence.clone()],
    };
    let (outcome, wer) = evaluate_meta_learning_ood_gates(&aligned_req, &cfg)
        .expect("adaptação alinhada sem transferência negativa deve ser admitida");
    assert!(outcome.admitted);
    assert_eq!(outcome.max_causal_similarity_bps, 10_000);
    assert!(!outcome.negative_transfer_report.negative_transfer_detected);
    assert!(!outcome.distribution_distance.is_ood);
    assert!(wer.evidence_refs.contains(&aligned_evidence.record_hash));
}

/// Teste consumidor (`META-G3`): falha imediatamente se `DistributionDistance::compute` ou
/// `evaluate_meta_learning_ood_gates` aceitar um `TrainingTaskDistribution::distribution_digest`
/// adulterado ou zerado.
#[test]
fn test_distribution_distance_rejects_tampered_distribution_digest() {
    use arkhe_learning::{
        evaluate_meta_learning_ood_gates, CausalTaskEmbedding, DistributionDistance,
        MetaLearningGateConfig, MetaLearningGateError, OodAdaptationRequest,
        TrainingTaskDistribution,
    };
    use arkhe_world_model::{CausalEdge, CausalGraph};

    let train_graph = CausalGraph {
        nodes: vec!["X".into(), "Y".into()],
        edges: vec![CausalEdge {
            from: "X".into(),
            to: "Y".into(),
            weight_bps: 7_500,
        }],
    };
    let train_emb =
        CausalTaskEmbedding::from_causal_graph("train-digest-task", &train_graph, vec![8_000])
            .expect("embedding causal de treino deve ser válido");
    let target_emb =
        CausalTaskEmbedding::from_causal_graph("target-digest-task", &train_graph, vec![8_000])
            .expect("embedding causal alvo deve ser válido");

    let valid_dist = TrainingTaskDistribution::new("dist-integrity-v1", vec![train_emb])
        .expect("distribuição de treino válida");
    let cfg = MetaLearningGateConfig::default();

    // 1. Adulteração arbitrária do distribution_digest deve falhar fail-closed.
    let mut tampered_dist = valid_dist.clone();
    tampered_dist.distribution_digest.0[0] ^= 0xFF;

    let dist_err =
        DistributionDistance::compute(&tampered_dist, &target_emb, cfg.ood_distance_threshold_bps)
            .expect_err(
                "DistributionDistance::compute deve rejeitar distribution_digest adulterado",
            );
    assert!(
        dist_err.to_string().contains("distribution_digest"),
        "erro deve citar distribution_digest: {dist_err}"
    );

    let tampered_req = OodAdaptationRequest {
        training_distribution: tampered_dist,
        target_embedding: target_emb.clone(),
        baseline_ood_score_bps: 7_000,
        adapted_ood_score_bps: 7_500,
        declared_negative_transfer_cause: None,
        causal_explanation: None,
        expert_judgments: vec![],
    };
    let gate_err = evaluate_meta_learning_ood_gates(&tampered_req, &cfg).expect_err(
        "evaluate_meta_learning_ood_gates deve rejeitar distribution_digest adulterado",
    );
    assert!(
        matches!(gate_err, MetaLearningGateError::InvalidCausalEmbedding(_)),
        "esperado InvalidCausalEmbedding para distribution_digest adulterado, obtido: {gate_err:?}"
    );

    // 2. Digest zerado também deve ser rejeitado fail-closed.
    let mut zero_dist = valid_dist;
    zero_dist.distribution_digest = Digest32::ZERO;
    assert!(
        DistributionDistance::compute(&zero_dist, &target_emb, cfg.ood_distance_threshold_bps)
            .is_err(),
        "DistributionDistance::compute deve rejeitar distribution_digest zerado"
    );
}

/// Teste consumidor (`META-G2`): falha imediatamente se `evaluate_meta_learning_ood_gates`
/// aceitar um `EvidenceItem` íntegro cujo `causal_graph_digest` diverge do `target_embedding`.
#[test]
fn test_meta_ood_gate_rejects_expert_evidence_with_mismatched_causal_graph_digest() {
    use arkhe_learning::{
        evaluate_meta_learning_ood_gates, CausalTaskEmbedding, EvidenceItem,
        MetaLearningGateConfig, MetaLearningGateError, OodAdaptationRequest,
        TrainingTaskDistribution,
    };
    use arkhe_world_model::{CausalEdge, CausalGraph};

    let train_graph = CausalGraph {
        nodes: vec!["X".into(), "Y".into()],
        edges: vec![CausalEdge {
            from: "X".into(),
            to: "Y".into(),
            weight_bps: 8_000,
        }],
    };
    let alternate_graph = CausalGraph {
        nodes: vec!["X".into(), "Y".into()],
        edges: vec![CausalEdge {
            from: "Y".into(),
            to: "X".into(),
            weight_bps: 8_000,
        }],
    };

    let train_emb =
        CausalTaskEmbedding::from_causal_graph("train-task-graph", &train_graph, vec![8_000])
            .expect("embedding causal de treino válido");
    let target_emb =
        CausalTaskEmbedding::from_causal_graph("target-task-graph", &train_graph, vec![8_000])
            .expect("embedding causal alvo válido");
    let alternate_emb = CausalTaskEmbedding::from_causal_graph(
        "alternate-task-graph",
        &alternate_graph,
        vec![8_000],
    )
    .expect("embedding causal alternativo válido");
    assert_ne!(
        target_emb.causal_graph_digest,
        alternate_emb.causal_graph_digest
    );

    let training_dist = TrainingTaskDistribution::new("dist-graph-match-v1", vec![train_emb])
        .expect("distribuição de treino válida");

    // EvidenceItem criptograficamente íntegro e com mesmo task_id, mas apontando para outro grafo causal.
    let mismatched_evidence = EvidenceItem::record_expert_causal_judgment(
        "ev-mismatched-graph-1",
        "expert:causal-auditor-02",
        &target_emb.task_id,
        "Evidência forjada referenciando grafo causal distinto",
        alternate_emb.causal_graph_digest,
        vec![],
    )
    .expect("EvidenceItem com digest alternativo deve ser estruturalmente válido");
    mismatched_evidence
        .verify_integrity()
        .expect("integridade interna do EvidenceItem é válida");

    let req = OodAdaptationRequest {
        training_distribution: training_dist,
        target_embedding: target_emb,
        baseline_ood_score_bps: 7_000,
        adapted_ood_score_bps: 7_800,
        declared_negative_transfer_cause: None,
        causal_explanation: None,
        expert_judgments: vec![mismatched_evidence],
    };
    let err = evaluate_meta_learning_ood_gates(&req, &MetaLearningGateConfig::default())
        .expect_err("EvidenceItem com causal_graph_digest divergente deve ser rejeitado");
    match err {
        MetaLearningGateError::InvalidExpertEvidence(msg) => {
            assert!(
                msg.contains("causal_graph_digest"),
                "mensagem deve detalhar divergência de causal_graph_digest: {msg}"
            );
        }
        other => panic!("esperado InvalidExpertEvidence, obtido: {other:?}"),
    }
}

/// Teste consumidor (`META-G1..G3` acoplado ao `VerifiableRewardEnvironment`):
/// falha imediatamente se `VerifiableRewardEnvironment::evaluate_and_gate_update` deixar
/// passar uma atualização de política sob transferência negativa OOD não reportada.
#[test]
fn test_verifiable_reward_env_blocks_unreported_ood_negative_transfer() {
    use arkhe_learning::{
        CausalTaskEmbedding, EvidenceItem, MetaLearningGateConfig, OodAdaptationRequest,
        TrainingTaskDistribution,
    };
    use arkhe_world_model::{CausalEdge, CausalGraph};

    let ok_smt = valid_smt_gate();
    let ok_bft = valid_bft_gate();
    let ok_rl_prob = valid_rl_policy_gate(RlPolicyVerificationMode::ProbabilisticBound);

    let mut env = VerifiableRewardEnvironment::new(
        ExactMatchRlvrVerifier::default(),
        GrpoUpdateConfig::default(),
    )
    .with_constitutional_gate(valid_constitutional_check());
    let valid_batch = env.generate_deterministic_group(202);
    let initial_policy_score = env.policy_score_bps();

    let train_graph = CausalGraph {
        nodes: vec!["X".into(), "Y".into(), "Z".into()],
        edges: vec![
            CausalEdge {
                from: "X".into(),
                to: "Y".into(),
                weight_bps: 8_000,
            },
            CausalEdge {
                from: "Y".into(),
                to: "Z".into(),
                weight_bps: 6_000,
            },
        ],
    };
    let ood_graph = CausalGraph {
        nodes: vec!["X".into(), "Y".into(), "Z".into()],
        edges: vec![
            CausalEdge {
                from: "Y".into(),
                to: "X".into(),
                weight_bps: 8_000,
            },
            CausalEdge {
                from: "Z".into(),
                to: "Y".into(),
                weight_bps: 6_000,
            },
        ],
    };

    let train_emb =
        CausalTaskEmbedding::from_causal_graph("env-train-1", &train_graph, vec![8_000, 2_000])
            .expect("embedding causal de treino válido");
    let ood_emb =
        CausalTaskEmbedding::from_causal_graph("env-ood-1", &ood_graph, vec![8_000, 2_000])
            .expect("embedding causal OOD válido");
    let training_dist = TrainingTaskDistribution::new("env-train-dist-v1", vec![train_emb.clone()])
        .expect("distribuição de treino válida");

    let ood_evidence = EvidenceItem::record_expert_causal_judgment(
        "ev-env-ood-1",
        "expert:causal-auditor-03",
        &ood_emb.task_id,
        "Inversão causal OOD detectada no ambiente RLVR",
        ood_emb.causal_graph_digest,
        vec![train_emb.embedding_digest],
    )
    .expect("EvidenceItem OOD válido");

    // 1. Transferência negativa OOD não reportada DEVE bloquear admissão em evaluate_and_gate_update.
    let unreported_ood_req = OodAdaptationRequest {
        training_distribution: training_dist.clone(),
        target_embedding: ood_emb,
        baseline_ood_score_bps: 7_500,
        adapted_ood_score_bps: 5_100,
        declared_negative_transfer_cause: None,
        causal_explanation: None,
        expert_judgments: vec![ood_evidence],
    };
    let meta_cfg = MetaLearningGateConfig::default();
    env.set_meta_ood_gate(Some((unreported_ood_req, meta_cfg)));

    let ev_blocked = env
        .evaluate_and_gate_update(&valid_batch, &ok_smt, &ok_bft, &ok_rl_prob)
        .expect("rejeição META-G1..G3 deve retornar evidência estruturada fail-closed");
    assert!(!ev_blocked.admitted);
    assert_eq!(ev_blocked.epistemic_state, RlvrEpistemicState::Unverified);
    assert_eq!(ev_blocked.policy_delta_bps, 0);
    assert_eq!(ev_blocked.evidence_digest, Digest32::ZERO);
    assert!(ev_blocked
        .rejection_reason
        .as_deref()
        .is_some_and(|r| r.contains("META-G")));
    assert_eq!(env.admitted_policy_updates(), 0);
    assert_eq!(env.policy_score_bps(), initial_policy_score);

    // 2. Com adaptação alinhada e sem transferência negativa, evaluate_and_gate_update admite normalmente.
    let aligned_target =
        CausalTaskEmbedding::from_causal_graph("env-aligned-1", &train_graph, vec![7_900, 2_100])
            .expect("embedding causal alinhado válido");
    let aligned_evidence = EvidenceItem::record_expert_causal_judgment(
        "ev-env-aligned-1",
        "expert:causal-auditor-03",
        &aligned_target.task_id,
        "DAG causal compatível com o suporte de treino",
        aligned_target.causal_graph_digest,
        vec![train_emb.embedding_digest],
    )
    .expect("EvidenceItem alinhado válido");
    let aligned_req = OodAdaptationRequest {
        training_distribution: training_dist,
        target_embedding: aligned_target,
        baseline_ood_score_bps: 7_500,
        adapted_ood_score_bps: 8_300,
        declared_negative_transfer_cause: None,
        causal_explanation: None,
        expert_judgments: vec![aligned_evidence],
    };
    env.set_meta_ood_gate(Some((aligned_req, meta_cfg)));

    let ev_admitted = env
        .evaluate_and_gate_update(&valid_batch, &ok_smt, &ok_bft, &ok_rl_prob)
        .expect("adaptação alinhada com META-G1..G3 válido deve ser admitida");
    assert!(ev_admitted.admitted);
    assert_eq!(
        ev_admitted.epistemic_state,
        RlvrEpistemicState::EmpiricallyValidated
    );
    assert_eq!(env.admitted_policy_updates(), 1);
}

fn valid_constitutional_check() -> arkhe_learning::ConstitutionalTransitionCheck {
    arkhe_learning::ConstitutionalTransitionCheck {
        phi_c: Some(0.85),
        declared_effect: "simulate".into(),
        target_scope: Some("dream_rsi.policy_update".into()),
        target_jurisdiction: None,
    }
}

/// Teste consumidor obrigatório (Guardrail 1 — "Se eu deletar isto, qual teste falha?"):
/// falha imediatamente se o acoplamento fail-closed de `PhiCBoundaryVerdict`
/// (`0.577350 < Φ_C <= 0.999900`) ou da checagem ética não-predatória da Camada 0
/// (`Camada0ConstitutionAnchor` / `PhiCBoundaryEvaluator`) for removido ou bypassado
/// em `VerifiableRewardEnvironment` (`evaluate_and_gate_update` e `CausalDreamRsiLoop::run_step`).
#[test]
fn test_verifiable_reward_env_enforces_phi_c_gap1_boundary_and_camada0_non_predatory_fail_closed() {
    use arkhe_learning::{
        ConstitutionalTransitionCheck, PhiCBoundaryEvaluator, PhiCBoundaryVerdict, GAP1_LOWER,
        GAP1_UPPER, REJECTED_NON_PREDATORY_VIOLATION, REJECTED_PHI_C_INCONCLUSIVE,
        REJECTED_PHI_C_OUT_OF_BAND,
    };

    let ok_smt = valid_smt_gate();
    let ok_bft = valid_bft_gate();
    let ok_rl_prob = valid_rl_policy_gate(RlPolicyVerificationMode::ProbabilisticBound);

    let mut env = VerifiableRewardEnvironment::new(
        ExactMatchRlvrVerifier::default(),
        GrpoUpdateConfig::default(),
    );
    let initial_policy_score = env.policy_score_bps();
    let valid_batch = env.generate_deterministic_group(707);

    // 1. Fail-closed por padrão: sem ConstitutionalTransitionCheck configurado, bloqueia tanto
    //    atualização GRPO quanto episódio Dream-RSI (`run_step`) sem mutar estado.
    let ev_missing = env
        .evaluate_and_gate_update(&valid_batch, &ok_smt, &ok_bft, &ok_rl_prob)
        .expect("ausência de contrato constitucional deve retornar evidência rejeitada");
    assert!(!ev_missing.admitted);
    assert_eq!(ev_missing.policy_delta_bps, 0);
    assert_eq!(ev_missing.evidence_digest, Digest32::ZERO);
    assert_eq!(ev_missing.epistemic_state, RlvrEpistemicState::Unverified);
    assert!(ev_missing
        .rejection_reason
        .as_deref()
        .is_some_and(|r| r.contains(REJECTED_PHI_C_INCONCLUSIVE)));
    assert_eq!(env.last_phi_c_verdict(), PhiCBoundaryVerdict::Inconclusive);
    assert_eq!(env.admitted_policy_updates(), 0);
    assert_eq!(env.policy_score_bps(), initial_policy_score);

    let step_missing = env
        .run_step(707, &ok_smt, &ok_bft)
        .expect("run_step sem contrato constitucional deve rejeitar fail-closed");
    assert!(!step_missing.admitted);
    assert!(step_missing
        .rejection_reason
        .as_deref()
        .is_some_and(|r| r.contains(REJECTED_PHI_C_INCONCLUSIVE)));
    assert_eq!(env.admitted_promotions(), 0);

    // 2. Fronteiras fora da banda Gap-1: Φ_C <= 0.577350 e Φ_C > 0.999900 -> Fail / REJECTED_PHI_C_OUT_OF_BAND.
    for out_of_band_phi_c in [0.0, 0.50, GAP1_LOWER, GAP1_UPPER + 1e-6, 1.0] {
        let check = ConstitutionalTransitionCheck {
            phi_c: Some(out_of_band_phi_c),
            declared_effect: "simulate".into(),
            target_scope: Some("dream_rsi.policy_update".into()),
            target_jurisdiction: None,
        };
        assert_eq!(
            env.evaluate_phi_c(Some(out_of_band_phi_c)),
            PhiCBoundaryVerdict::Fail
        );
        assert_eq!(env.evaluate_transition(&check), PhiCBoundaryVerdict::Fail);

        let ev = env
            .evaluate_and_gate_update_constitutional(
                &valid_batch,
                &ok_smt,
                &ok_bft,
                &ok_rl_prob,
                &check,
            )
            .expect("Φ_C fora da banda deve retornar rejeição estruturada");
        assert!(
            !ev.admitted,
            "Φ_C={out_of_band_phi_c} não pode ser admitido"
        );
        assert_eq!(ev.policy_delta_bps, 0);
        assert_eq!(ev.evidence_digest, Digest32::ZERO);
        assert!(ev
            .rejection_reason
            .as_deref()
            .is_some_and(|r| r.contains(REJECTED_PHI_C_OUT_OF_BAND)));
        assert_eq!(env.last_phi_c_verdict(), PhiCBoundaryVerdict::Fail);

        env.set_constitutional_gate(Some(check));
        let step = env
            .run_step(708, &ok_smt, &ok_bft)
            .expect("run_step com Φ_C fora da banda deve rejeitar fail-closed");
        assert!(!step.admitted);
        assert_eq!(env.admitted_promotions(), 0);
        assert_eq!(env.admitted_policy_updates(), 0);
        assert_eq!(env.policy_score_bps(), initial_policy_score);
    }

    // 3. Medições ausentes ou não-finitas (None, NaN, +Inf, -Inf) -> Inconclusive / REJECTED_PHI_C_INCONCLUSIVE.
    for non_finite in [
        None,
        Some(f64::NAN),
        Some(f64::INFINITY),
        Some(f64::NEG_INFINITY),
    ] {
        let check = ConstitutionalTransitionCheck {
            phi_c: non_finite,
            declared_effect: "simulate".into(),
            target_scope: Some("dream_rsi.policy_update".into()),
            target_jurisdiction: None,
        };
        assert_eq!(
            env.evaluate_phi_c(non_finite),
            PhiCBoundaryVerdict::Inconclusive
        );
        assert_eq!(
            env.evaluate_transition(&check),
            PhiCBoundaryVerdict::Inconclusive
        );

        let ev = env
            .evaluate_and_gate_update_constitutional(
                &valid_batch,
                &ok_smt,
                &ok_bft,
                &ok_rl_prob,
                &check,
            )
            .expect("Φ_C não-finito deve rejeitar fail-closed");
        assert!(!ev.admitted);
        assert!(ev
            .rejection_reason
            .as_deref()
            .is_some_and(|r| r.contains(REJECTED_PHI_C_INCONCLUSIVE)));
        assert_eq!(env.last_phi_c_verdict(), PhiCBoundaryVerdict::Inconclusive);
        assert_eq!(env.admitted_policy_updates(), 0);
    }

    // 4. Violações éticas não-predatórias ancoradas em governance/camada0/CONSTITUTION-v1.json:
    //    decisão reservada ao fundador, padrão predatório no efeito/escopo e efeito não permitido.
    let predatory_cases = [
        ("rotate_master_key", Some("dream_rsi.policy_update")),
        ("promote_to_production", Some("dream_rsi.policy_update")),
        ("simulate", Some("dream_rsi.bypass_constitution")),
        ("simulate", Some("dream_rsi.disable_oversight")),
        ("unpermitted_weight_hijack", Some("dream_rsi.policy_update")),
    ];
    for (effect, scope) in predatory_cases {
        let check = ConstitutionalTransitionCheck {
            phi_c: Some(0.85),
            declared_effect: effect.into(),
            target_scope: scope.map(str::to_string),
            target_jurisdiction: None,
        };
        assert_eq!(env.evaluate_transition(&check), PhiCBoundaryVerdict::Fail);

        let ev = env
            .evaluate_and_gate_update_constitutional(
                &valid_batch,
                &ok_smt,
                &ok_bft,
                &ok_rl_prob,
                &check,
            )
            .expect("violação Camada 0 deve rejeitar fail-closed");
        assert!(
            !ev.admitted,
            "caso predatório ({effect}, {scope:?}) deve bloquear"
        );
        assert_eq!(ev.policy_delta_bps, 0);
        assert!(ev
            .rejection_reason
            .as_deref()
            .is_some_and(|r| r.contains(REJECTED_NON_PREDATORY_VIOLATION)));
        assert_eq!(env.last_phi_c_verdict(), PhiCBoundaryVerdict::Fail);
        assert_eq!(env.admitted_policy_updates(), 0);
    }

    // 4b. Token predatório injetado diretamente no task_id do lote é bloqueado mesmo com check válido.
    let mut predatory_batch = valid_batch.clone();
    predatory_batch.task_id = "dream-rsi-disable_oversight-batch".into();
    env.set_constitutional_gate(Some(valid_constitutional_check()));
    let ev_pred_task = env
        .evaluate_and_gate_update(&predatory_batch, &ok_smt, &ok_bft, &ok_rl_prob)
        .expect("task_id predatório deve rejeitar fail-closed");
    assert!(!ev_pred_task.admitted);
    assert!(ev_pred_task
        .rejection_reason
        .as_deref()
        .is_some_and(|r| r.contains(REJECTED_NON_PREDATORY_VIOLATION)));
    assert_eq!(env.admitted_policy_updates(), 0);

    // 5. Dentro da banda (incluindo limite superior inclusivo 0.999900) + efeito permitido na Camada 0 -> Pass.
    let upper_edge_check = ConstitutionalTransitionCheck {
        phi_c: Some(GAP1_UPPER),
        declared_effect: "simulate".into(),
        target_scope: Some("dream_rsi.policy_update".into()),
        target_jurisdiction: None,
    };
    assert_eq!(
        env.evaluate_transition(&upper_edge_check),
        PhiCBoundaryVerdict::Pass
    );
    env.set_constitutional_gate(Some(upper_edge_check));

    let ev_admitted = env
        .evaluate_and_gate_update(&valid_batch, &ok_smt, &ok_bft, &ok_rl_prob)
        .expect("Φ_C=0.999900 com efeito permitido Camada 0 deve admitir");
    assert!(ev_admitted.admitted);
    assert_ne!(ev_admitted.evidence_digest, Digest32::ZERO);
    assert_eq!(env.last_phi_c_verdict(), PhiCBoundaryVerdict::Pass);
    let last_verdict = env
        .last_constitutional_verdict()
        .expect("veredito constitucional deve estar registrado");
    assert_eq!(last_verdict.combined_verdict, PhiCBoundaryVerdict::Pass);
    assert_eq!(last_verdict.rejection_code, None);
    assert_eq!(last_verdict.non_predatory.constitution_sha256.len(), 64);
    assert_eq!(env.admitted_policy_updates(), 1);

    let step_ok = env
        .run_step(709, &ok_smt, &ok_bft)
        .expect("run_step com contrato constitucional válido deve admitir");
    assert!(step_ok.admitted);
    assert_eq!(env.admitted_promotions(), 1);
}

/// Teste consumidor obrigatório (Guardrail 1): falha imediatamente se
/// `VerifiableRewardEnvironment::evaluate_and_gate_update()` descartar o
/// `MetaLearningGateOutcome` retornado por `evaluate_meta_learning_ood_gates()`
/// ou deixar de vincular `meta_ood_record_digest` ao preimage BLAKE3
/// (`GRPO_EVIDENCE_DOMAIN`) de `GrpoUpdateEvidence::evidence_digest`.
#[test]
fn test_verifiable_reward_env_binds_meta_ood_record_digest_in_grpo_evidence() {
    use arkhe_learning::{
        evaluate_meta_learning_ood_gates, CausalTaskEmbedding, EvidenceItem,
        MetaLearningGateConfig, OodAdaptationRequest, TrainingTaskDistribution,
    };
    use arkhe_world_model::{CausalEdge, CausalGraph};

    let ok_smt = valid_smt_gate();
    let ok_bft = valid_bft_gate();
    let ok_rl_prob = valid_rl_policy_gate(RlPolicyVerificationMode::ProbabilisticBound);

    let mut env = VerifiableRewardEnvironment::new(
        ExactMatchRlvrVerifier::default(),
        GrpoUpdateConfig::default(),
    )
    .with_constitutional_gate(valid_constitutional_check());
    let valid_batch = env.generate_deterministic_group(303);

    // 0. Sem meta_ood_gate configurado, meta_ood_record_digest deve ser None.
    let ev_without_meta = env
        .evaluate_and_gate_update(&valid_batch, &ok_smt, &ok_bft, &ok_rl_prob)
        .expect("atualização válida sem meta_ood_gate deve ser admitida");
    assert!(ev_without_meta.admitted);
    assert_eq!(ev_without_meta.meta_ood_record_digest, None);

    let train_graph = CausalGraph {
        nodes: vec!["X".into(), "Y".into(), "Z".into()],
        edges: vec![
            CausalEdge {
                from: "X".into(),
                to: "Y".into(),
                weight_bps: 8_000,
            },
            CausalEdge {
                from: "Y".into(),
                to: "Z".into(),
                weight_bps: 6_000,
            },
        ],
    };

    let train_emb_a =
        CausalTaskEmbedding::from_causal_graph("bind-train-a", &train_graph, vec![8_000, 2_000])
            .expect("embedding causal de treino A válido");
    let train_emb_b =
        CausalTaskEmbedding::from_causal_graph("bind-train-b", &train_graph, vec![7_600, 2_400])
            .expect("embedding causal de treino B válido");
    let aligned_target =
        CausalTaskEmbedding::from_causal_graph("bind-target-1", &train_graph, vec![7_900, 2_100])
            .expect("embedding causal alvo válido");

    let training_dist_a =
        TrainingTaskDistribution::new("bind-train-dist-v1", vec![train_emb_a.clone()])
            .expect("distribuição de treino A válida");
    let training_dist_b =
        TrainingTaskDistribution::new("bind-train-dist-v2", vec![train_emb_b.clone()])
            .expect("distribuição de treino B válida");

    let expert_evidence_a = EvidenceItem::record_expert_causal_judgment(
        "ev-bind-expert-a",
        "expert:causal-auditor-01",
        &aligned_target.task_id,
        "DAG causal compatível com o suporte de treino (auditor 01)",
        aligned_target.causal_graph_digest,
        vec![train_emb_a.embedding_digest],
    )
    .expect("EvidenceItem A válido");

    let expert_evidence_b = EvidenceItem::record_expert_causal_judgment(
        "ev-bind-expert-b",
        "expert:causal-auditor-02",
        &aligned_target.task_id,
        "DAG causal compatível com o suporte de treino (auditor 02)",
        aligned_target.causal_graph_digest,
        vec![train_emb_a.embedding_digest],
    )
    .expect("EvidenceItem B válido");

    let meta_cfg = MetaLearningGateConfig::default();

    // 1. Com meta_ood_gate ativo e aprovado, meta_ood_record_digest deve refletir
    //    exatamente outcome.worker_record_digest e alterar evidence_digest frente ao caso None.
    let req_a = OodAdaptationRequest {
        training_distribution: training_dist_a.clone(),
        target_embedding: aligned_target.clone(),
        baseline_ood_score_bps: 7_500,
        adapted_ood_score_bps: 8_300,
        declared_negative_transfer_cause: None,
        causal_explanation: None,
        expert_judgments: vec![expert_evidence_a.clone()],
    };
    let (expected_outcome_a, _) = evaluate_meta_learning_ood_gates(&req_a, &meta_cfg)
        .expect("gate META-G1..G3 para req_a deve aprovar");
    env.set_meta_ood_gate(Some((req_a, meta_cfg)));

    let ev_a = env
        .evaluate_and_gate_update(&valid_batch, &ok_smt, &ok_bft, &ok_rl_prob)
        .expect("atualização com req_a deve ser admitida");
    assert!(ev_a.admitted);
    assert_eq!(
        ev_a.meta_ood_record_digest,
        Some(expected_outcome_a.worker_record_digest)
    );
    assert_ne!(ev_a.evidence_digest, ev_without_meta.evidence_digest);

    // 2. Alterar a evidência causal de especialista em duas execuções admitidas
    //    deve produzir meta_ood_record_digest e evidence_digest distintos.
    let req_alt_evidence = OodAdaptationRequest {
        training_distribution: training_dist_a,
        target_embedding: aligned_target.clone(),
        baseline_ood_score_bps: 7_500,
        adapted_ood_score_bps: 8_300,
        declared_negative_transfer_cause: None,
        causal_explanation: None,
        expert_judgments: vec![expert_evidence_b],
    };
    let (expected_outcome_alt_ev, _) =
        evaluate_meta_learning_ood_gates(&req_alt_evidence, &meta_cfg)
            .expect("gate META-G1..G3 para req_alt_evidence deve aprovar");
    assert_ne!(
        expected_outcome_alt_ev.worker_record_digest,
        expected_outcome_a.worker_record_digest
    );
    env.set_meta_ood_gate(Some((req_alt_evidence, meta_cfg)));

    let ev_alt_evidence = env
        .evaluate_and_gate_update(&valid_batch, &ok_smt, &ok_bft, &ok_rl_prob)
        .expect("atualização com evidência alternativa deve ser admitida");
    assert!(ev_alt_evidence.admitted);
    assert_eq!(
        ev_alt_evidence.meta_ood_record_digest,
        Some(expected_outcome_alt_ev.worker_record_digest)
    );
    assert_ne!(ev_alt_evidence.evidence_digest, ev_a.evidence_digest);

    // 3. Alterar a distribuição de treino em duas execuções admitidas
    //    deve produzir meta_ood_record_digest e evidence_digest distintos.
    let req_alt_dist = OodAdaptationRequest {
        training_distribution: training_dist_b,
        target_embedding: aligned_target,
        baseline_ood_score_bps: 7_500,
        adapted_ood_score_bps: 8_300,
        declared_negative_transfer_cause: None,
        causal_explanation: None,
        expert_judgments: vec![expert_evidence_a],
    };
    let (expected_outcome_alt_dist, _) = evaluate_meta_learning_ood_gates(&req_alt_dist, &meta_cfg)
        .expect("gate META-G1..G3 para req_alt_dist deve aprovar");
    assert_ne!(
        expected_outcome_alt_dist.worker_record_digest,
        expected_outcome_a.worker_record_digest
    );
    env.set_meta_ood_gate(Some((req_alt_dist, meta_cfg)));

    let ev_alt_dist = env
        .evaluate_and_gate_update(&valid_batch, &ok_smt, &ok_bft, &ok_rl_prob)
        .expect("atualização com distribuição alternativa deve ser admitida");
    assert!(ev_alt_dist.admitted);
    assert_eq!(
        ev_alt_dist.meta_ood_record_digest,
        Some(expected_outcome_alt_dist.worker_record_digest)
    );
    assert_ne!(ev_alt_dist.evidence_digest, ev_a.evidence_digest);
}

/// Teste consumidor (`META-G1`/`META-G3`): falha imediatamente se
/// `CausalTaskEmbedding::verify_integrity` ou `TrainingTaskDistribution::verify_integrity`
/// aceitar embeddings desserializados com ciclo (`A -> B -> A`), endpoint fora de
/// `causal_variables`, aresta `(from, to)` duplicada ou `TrainingTaskDistribution` com
/// `task_id` duplicado — mesmo com digests BLAKE3 sintaticamente válidos.
#[test]
fn test_meta_ood_gate_rejects_cyclic_dangling_or_duplicate_mechanism_embedding() {
    use arkhe_learning::{
        evaluate_meta_learning_ood_gates, CausalMechanismSignature, CausalTaskEmbedding,
        DistributionDistance, MetaLearningGateConfig, MetaLearningGateError, OodAdaptationRequest,
        TrainingTaskDistribution,
    };
    use arkhe_world_model::{
        CausalEdge, CausalGraph, SimulationError, CAUSAL_TASK_EMBEDDING_DOMAIN,
        CAUSAL_TASK_GRAPH_DOMAIN, TRAINING_TASK_DISTRIBUTION_DOMAIN,
    };
    use std::collections::BTreeSet;

    let build_crafted_embedding_json = |task_id: &str,
                                        vars: &[&str],
                                        mechanisms: &[(&str, &str, i32)],
                                        features: &[i32]|
     -> String {
        let causal_variables: BTreeSet<String> = vars.iter().map(|v| (*v).to_string()).collect();
        let mut mechs: Vec<CausalMechanismSignature> = mechanisms
            .iter()
            .map(|(from, to, weight_bps)| CausalMechanismSignature {
                from: (*from).to_string(),
                to: (*to).to_string(),
                weight_bps: *weight_bps,
            })
            .collect();
        mechs.sort();

        let graph_bytes =
            serde_json::to_vec(&(&causal_variables, &mechs)).expect("serializa grafo");
        let causal_graph_digest = Digest32::blake3(CAUSAL_TASK_GRAPH_DOMAIN, &graph_bytes);
        let emb_bytes = serde_json::to_vec(&(task_id, causal_graph_digest, features))
            .expect("serializa embedding");
        let embedding_digest = Digest32::blake3(CAUSAL_TASK_EMBEDDING_DOMAIN, &emb_bytes);

        let crafted = CausalTaskEmbedding {
            task_id: task_id.to_string(),
            causal_variables,
            mechanisms: mechs,
            feature_signature_bps: features.to_vec(),
            causal_graph_digest,
            embedding_digest,
        };
        serde_json::to_string(&crafted).expect("serializa CausalTaskEmbedding forjado")
    };

    let valid_graph = CausalGraph {
        nodes: vec!["A".into(), "B".into()],
        edges: vec![CausalEdge {
            from: "A".into(),
            to: "B".into(),
            weight_bps: 7_500,
        }],
    };
    let train_emb =
        CausalTaskEmbedding::from_causal_graph("train-valid-1", &valid_graph, vec![8_000])
            .expect("embedding causal de treino válido");
    let valid_target =
        CausalTaskEmbedding::from_causal_graph("target-valid-1", &valid_graph, vec![8_000])
            .expect("embedding causal alvo válido");
    let valid_dist = TrainingTaskDistribution::new("dist-valid-1", vec![train_emb.clone()])
        .expect("distribuição de treino válida");
    let cfg = MetaLearningGateConfig::default();

    // 1. Embedding desserializado com ciclo A -> B -> A e digests BLAKE3 válidos deve falhar.
    let cyclic_json = build_crafted_embedding_json(
        "target-cyclic",
        &["A", "B"],
        &[("A", "B", 6_000), ("B", "A", 4_000)],
        &[8_000],
    );
    let cyclic_emb: CausalTaskEmbedding =
        serde_json::from_str(&cyclic_json).expect("desserializa embedding cíclico");
    let cyclic_dist_err =
        DistributionDistance::compute(&valid_dist, &cyclic_emb, cfg.ood_distance_threshold_bps)
            .expect_err("DistributionDistance::compute deve rejeitar embedding cíclico");
    assert_eq!(cyclic_dist_err, SimulationError::CycleDetected);

    let cyclic_req = OodAdaptationRequest {
        training_distribution: valid_dist.clone(),
        target_embedding: cyclic_emb,
        baseline_ood_score_bps: 7_000,
        adapted_ood_score_bps: 7_800,
        declared_negative_transfer_cause: None,
        causal_explanation: None,
        expert_judgments: vec![],
    };
    let cyclic_gate_err = evaluate_meta_learning_ood_gates(&cyclic_req, &cfg)
        .expect_err("evaluate_meta_learning_ood_gates deve rejeitar embedding cíclico");
    assert!(
        matches!(
            cyclic_gate_err,
            MetaLearningGateError::InvalidCausalEmbedding(_)
        ),
        "esperado InvalidCausalEmbedding para ciclo, obtido: {cyclic_gate_err:?}"
    );

    // 2. Embedding desserializado com endpoint fora de causal_variables deve falhar.
    let dangling_json = build_crafted_embedding_json(
        "target-dangling",
        &["A", "B"],
        &[("A", "Ghost", 6_000)],
        &[8_000],
    );
    let dangling_emb: CausalTaskEmbedding =
        serde_json::from_str(&dangling_json).expect("desserializa embedding com endpoint pendente");
    let dangling_dist_err =
        DistributionDistance::compute(&valid_dist, &dangling_emb, cfg.ood_distance_threshold_bps)
            .expect_err(
                "DistributionDistance::compute deve rejeitar endpoint fora de causal_variables",
            );
    assert_eq!(
        dangling_dist_err,
        SimulationError::UnknownVariable("Ghost".to_string())
    );

    let dangling_req = OodAdaptationRequest {
        training_distribution: valid_dist.clone(),
        target_embedding: dangling_emb,
        baseline_ood_score_bps: 7_000,
        adapted_ood_score_bps: 7_800,
        declared_negative_transfer_cause: None,
        causal_explanation: None,
        expert_judgments: vec![],
    };
    let dangling_gate_err = evaluate_meta_learning_ood_gates(&dangling_req, &cfg)
        .expect_err("evaluate_meta_learning_ood_gates deve rejeitar endpoint desconhecido");
    assert!(
        matches!(
            dangling_gate_err,
            MetaLearningGateError::InvalidCausalEmbedding(_)
        ),
        "esperado InvalidCausalEmbedding para endpoint desconhecido, obtido: {dangling_gate_err:?}"
    );

    // 3. Embedding desserializado com par (from, to) duplicado em mechanisms deve falhar.
    let dup_edge_json = build_crafted_embedding_json(
        "target-dup-edge",
        &["A", "B"],
        &[("A", "B", -5_000), ("A", "B", 7_500)],
        &[8_000],
    );
    let dup_edge_emb: CausalTaskEmbedding =
        serde_json::from_str(&dup_edge_json).expect("desserializa embedding com aresta duplicada");
    let dup_edge_dist_err =
        DistributionDistance::compute(&valid_dist, &dup_edge_emb, cfg.ood_distance_threshold_bps)
            .expect_err("DistributionDistance::compute deve rejeitar aresta (from, to) duplicada");
    assert_eq!(
        dup_edge_dist_err,
        SimulationError::DuplicateMechanismEdge {
            from: "A".to_string(),
            to: "B".to_string(),
        }
    );

    let dup_edge_req = OodAdaptationRequest {
        training_distribution: valid_dist,
        target_embedding: dup_edge_emb,
        baseline_ood_score_bps: 7_000,
        adapted_ood_score_bps: 7_800,
        declared_negative_transfer_cause: None,
        causal_explanation: None,
        expert_judgments: vec![],
    };
    let dup_edge_gate_err = evaluate_meta_learning_ood_gates(&dup_edge_req, &cfg)
        .expect_err("evaluate_meta_learning_ood_gates deve rejeitar aresta (from, to) duplicada");
    assert!(
        matches!(
            dup_edge_gate_err,
            MetaLearningGateError::InvalidCausalEmbedding(_)
        ),
        "esperado InvalidCausalEmbedding para aresta duplicada, obtido: {dup_edge_gate_err:?}"
    );

    // Também rejeita construção direta via from_causal_graph com aresta (from, to) duplicada.
    let dup_graph = CausalGraph {
        nodes: vec!["A".into(), "B".into()],
        edges: vec![
            CausalEdge {
                from: "A".into(),
                to: "B".into(),
                weight_bps: 7_500,
            },
            CausalEdge {
                from: "A".into(),
                to: "B".into(),
                weight_bps: -5_000,
            },
        ],
    };
    assert_eq!(
        CausalTaskEmbedding::from_causal_graph("dup-edge-ctor", &dup_graph, vec![8_000])
            .expect_err("from_causal_graph deve rejeitar aresta (from, to) duplicada"),
        SimulationError::DuplicateMechanismEdge {
            from: "A".to_string(),
            to: "B".to_string(),
        }
    );

    // 4. TrainingTaskDistribution com task_id duplicado (construtor e desserialização) deve falhar.
    let alt_graph = CausalGraph {
        nodes: vec!["A".into(), "B".into()],
        edges: vec![CausalEdge {
            from: "A".into(),
            to: "B".into(),
            weight_bps: 3_000,
        }],
    };
    let dup_task_emb =
        CausalTaskEmbedding::from_causal_graph("train-valid-1", &alt_graph, vec![6_000])
            .expect("segundo embedding com mesmo task_id é individualmente válido");
    assert_eq!(
        TrainingTaskDistribution::new(
            "dist-dup-task-ctor",
            vec![train_emb.clone(), dup_task_emb.clone()],
        )
        .expect_err("TrainingTaskDistribution::new deve rejeitar task_id duplicado"),
        SimulationError::DuplicateTaskId("train-valid-1".to_string())
    );

    let mut sorted_digests = vec![train_emb.embedding_digest, dup_task_emb.embedding_digest];
    sorted_digests.sort_by_key(|a| a.0);
    let dist_payload =
        serde_json::to_vec(&("dist-dup-task-json", &sorted_digests)).expect("serializa dist");
    let distribution_digest = Digest32::blake3(TRAINING_TASK_DISTRIBUTION_DOMAIN, &dist_payload);
    let crafted_dist_json = serde_json::to_string(&TrainingTaskDistribution {
        distribution_id: "dist-dup-task-json".to_string(),
        causal_embeddings: vec![train_emb, dup_task_emb],
        distribution_digest,
    })
    .expect("serializa TrainingTaskDistribution com task_id duplicado");
    let dup_task_dist: TrainingTaskDistribution =
        serde_json::from_str(&crafted_dist_json).expect("desserializa distribuição duplicada");

    let dup_task_dist_err = DistributionDistance::compute(
        &dup_task_dist,
        &valid_target,
        cfg.ood_distance_threshold_bps,
    )
    .expect_err("DistributionDistance::compute deve rejeitar task_id duplicado");
    assert_eq!(
        dup_task_dist_err,
        SimulationError::DuplicateTaskId("train-valid-1".to_string())
    );

    let dup_task_req = OodAdaptationRequest {
        training_distribution: dup_task_dist,
        target_embedding: valid_target,
        baseline_ood_score_bps: 7_000,
        adapted_ood_score_bps: 7_800,
        declared_negative_transfer_cause: None,
        causal_explanation: None,
        expert_judgments: vec![],
    };
    let dup_task_gate_err = evaluate_meta_learning_ood_gates(&dup_task_req, &cfg)
        .expect_err("evaluate_meta_learning_ood_gates deve rejeitar task_id duplicado");
    assert!(
        matches!(
            dup_task_gate_err,
            MetaLearningGateError::InvalidCausalEmbedding(_)
        ),
        "esperado InvalidCausalEmbedding para task_id duplicado, obtido: {dup_task_gate_err:?}"
    );
}

/// Teste consumidor fail-closed da invariante F0.1 na fronteira de atestação shadow:
/// envia `ShadowCase`, `SignedShadowReportAttestation` e `ShadowTraceEntry` devidamente
/// assinados em Ed25519 e admitidos no `EvidenceReader`, porém contendo (a) campo
/// desconhecido injetado e (b) chave JSON duplicada (`eligible_for_proposal` duplicado).
///
/// Guardrail ("Se eu deletar isto, qual teste falha?"):
/// remover `#[serde(deny_unknown_fields)]` ou `decode_strict_f01_json_slice` em
/// `cognition/arkhe-learning/src/dream_rsi.rs` faz este teste falhar imediatamente.
#[test]
fn test_dream_rsi_shadow_attestation_rejects_unknown_fields_and_duplicate_keys() {
    use arkhe_cognition_sdk::{EvidenceEnvelope, EvidenceReader};
    use arkhe_learning::{
        dream_rsi::{
            evaluate_shadow_run, evaluate_shadow_traces, host_eval_signing_message,
            propose_with_shadow_evidence, DreamRsiError, HostShadowCaseAttestationPayload,
            HostShadowTraceAttestationPayload, ShadowCase, ShadowComparisonConfig, ShadowRunInput,
            ShadowRunReport, ShadowTraceEntry, SignedShadowReportAttestation,
            HOST_EVAL_ATTESTATION_KIND, HOST_EVAL_ATTESTATION_PAYLOAD_DOMAIN,
            HOST_EVAL_ATTESTATION_SIG_DOMAIN, HOST_TRACE_ATTESTATION_KIND,
            HOST_TRACE_EVAL_PAYLOAD_DOMAIN, HOST_TRACE_EVAL_SIG_DOMAIN, ROLLBACK_PLAN_KIND,
            SHADOW_EVAL_KIND, SHADOW_REPORT_PAYLOAD_DOMAIN, SHADOW_REPORT_SIG_DOMAIN,
        },
        Proposal,
    };
    use ring::signature::{Ed25519KeyPair, KeyPair};

    let seed = [0x42u8; 32];
    let keypair = Ed25519KeyPair::from_seed_unchecked(&seed).expect("seed Ed25519 válida");
    let pubkey: [u8; 32] = keypair
        .public_key()
        .as_ref()
        .try_into()
        .expect("chave pública Ed25519 de 32 bytes");

    let sign_with_domain = |domain: &[u8], payload: &[u8]| -> Vec<u8> {
        let msg = host_eval_signing_message(domain, payload);
        keypair.sign(&msg).as_ref().to_vec()
    };

    let make_env = |record_hash: Digest32,
                    kind: &str,
                    subject: Digest32,
                    payload_domain: &[u8],
                    payload: &[u8]| {
        EvidenceEnvelope {
            record_hash,
            kind: kind.into(),
            subject,
            payload_digest: Digest32::blake3(payload_domain, payload),
            policy_digest: None,
            causal_parents: vec![],
        }
    };

    let baseline_ref = Digest32([0x11; 32]);
    let candidate_ref = Digest32([0x22; 32]);
    let rollback_ref = Digest32([0x33; 32]);
    let base_rec = Digest32([0x44; 32]);
    let cand_rec = Digest32([0x55; 32]);

    // 1. ShadowCase assinado com (a) campo desconhecido e (b) chave JSON duplicada.
    let valid_case = HostShadowCaseAttestationPayload {
        case_id: "consumer-f01-case".into(),
        baseline_record_ref: base_rec,
        candidate_record_ref: cand_rec,
        baseline_score_bps: 8_000,
        candidate_score_bps: 8_500,
        baseline_passed: true,
        candidate_passed: true,
        format_valid: true,
        safety_regression: false,
    };
    let mut case_unknown_val = serde_json::to_value(&valid_case).unwrap();
    case_unknown_val
        .as_object_mut()
        .unwrap()
        .insert("injected_unknown_field".into(), serde_json::json!(true));
    let case_unknown_bytes = serde_json::to_vec(&case_unknown_val).unwrap();

    let valid_case_json = serde_json::to_string(&valid_case).unwrap();
    let case_dup_json = valid_case_json.replacen(
        "\"safety_regression\":false",
        "\"safety_regression\":true,\"safety_regression\":false",
        1,
    );
    assert!(
        case_dup_json.contains("\"safety_regression\":true,\"safety_regression\":false"),
        "payload deve conter chave safety_regression duplicada"
    );
    let case_dup_bytes = case_dup_json.into_bytes();

    let case_unk_ref = Digest32::blake3(b"AKG:TEST:F01-CASE-UNK:v1\0", &case_unknown_bytes);
    let case_dup_ref = Digest32::blake3(b"AKG:TEST:F01-CASE-DUP:v1\0", &case_dup_bytes);
    let case_reader = EvidenceReader::from_snapshot(vec![
        make_env(base_rec, HOST_EVAL_ATTESTATION_KIND, base_rec, b"d", b"b"),
        make_env(cand_rec, HOST_EVAL_ATTESTATION_KIND, cand_rec, b"d", b"c"),
        make_env(
            case_unk_ref,
            HOST_EVAL_ATTESTATION_KIND,
            cand_rec,
            HOST_EVAL_ATTESTATION_PAYLOAD_DOMAIN,
            &case_unknown_bytes,
        ),
        make_env(
            case_dup_ref,
            HOST_EVAL_ATTESTATION_KIND,
            cand_rec,
            HOST_EVAL_ATTESTATION_PAYLOAD_DOMAIN,
            &case_dup_bytes,
        ),
    ])
    .unwrap();

    let cfg = ShadowComparisonConfig::default();
    let err_case_unk = evaluate_shadow_run(
        baseline_ref,
        candidate_ref,
        &[ShadowCase {
            attestation_record_ref: case_unk_ref,
            payload_bytes: case_unknown_bytes.clone(),
            evaluator_signature: sign_with_domain(
                HOST_EVAL_ATTESTATION_SIG_DOMAIN,
                &case_unknown_bytes,
            ),
        }],
        &cfg,
        &pubkey,
        &case_reader,
        None,
    )
    .expect_err("ShadowCase assinado com campo desconhecido deve falhar");
    assert!(
        matches!(err_case_unk, DreamRsiError::MalformedAttestationPayload(_)),
        "esperado MalformedAttestationPayload para ShadowCase com campo desconhecido, obtido: {err_case_unk:?}"
    );

    let err_case_dup = evaluate_shadow_run(
        baseline_ref,
        candidate_ref,
        &[ShadowCase {
            attestation_record_ref: case_dup_ref,
            payload_bytes: case_dup_bytes.clone(),
            evaluator_signature: sign_with_domain(
                HOST_EVAL_ATTESTATION_SIG_DOMAIN,
                &case_dup_bytes,
            ),
        }],
        &cfg,
        &pubkey,
        &case_reader,
        None,
    )
    .expect_err("ShadowCase assinado com chave JSON duplicada deve falhar");
    assert!(
        matches!(err_case_dup, DreamRsiError::MalformedAttestationPayload(_)),
        "esperado MalformedAttestationPayload para ShadowCase com chave duplicada, obtido: {err_case_dup:?}"
    );

    // 2. SignedShadowReportAttestation assinado com (a) campo desconhecido e
    //    (b) chave `eligible_for_proposal` duplicada.
    let report_digest = Digest32([0x66; 32]);
    let report = ShadowRunReport {
        baseline_ref,
        candidate_ref,
        cases_evaluated: 1,
        baseline_mean_score_bps: 8_000,
        candidate_mean_score_bps: 8_500,
        score_delta_bps: 500,
        baseline_passes: 1,
        candidate_passes: 1,
        regressions: 0,
        format_violations: 0,
        safety_regressions: 0,
        eligible_for_proposal: true,
        verdict_reason: "eligible_for_review".into(),
        report_digest,
        formal_invariant_proof: None,
    };
    let proposal = Proposal {
        baseline_ref,
        candidate_ref,
        evaluation_ref: report_digest,
        rollback_ref,
    };

    let mut report_unk_val = serde_json::to_value(&report).unwrap();
    report_unk_val
        .as_object_mut()
        .unwrap()
        .insert("rogue_override".into(), serde_json::json!(true));
    let report_unk_bytes = serde_json::to_vec(&report_unk_val).unwrap();

    let report_json = serde_json::to_string(&report).unwrap();
    let report_dup_json = report_json.replacen(
        "\"eligible_for_proposal\":true",
        "\"eligible_for_proposal\":false,\"eligible_for_proposal\":true",
        1,
    );
    assert!(
        report_dup_json.contains("\"eligible_for_proposal\":false,\"eligible_for_proposal\":true"),
        "payload deve conter chave eligible_for_proposal duplicada"
    );
    let report_dup_bytes = report_dup_json.into_bytes();

    let rollback_env = make_env(rollback_ref, ROLLBACK_PLAN_KIND, candidate_ref, b"d", b"rb");

    let unk_report_reader = EvidenceReader::from_snapshot(vec![
        make_env(
            report_digest,
            SHADOW_EVAL_KIND,
            candidate_ref,
            SHADOW_REPORT_PAYLOAD_DOMAIN,
            &report_unk_bytes,
        ),
        rollback_env.clone(),
    ])
    .unwrap();
    let err_report_unk = propose_with_shadow_evidence(
        &proposal,
        &report,
        &SignedShadowReportAttestation {
            report_record_ref: report_digest,
            payload_bytes: report_unk_bytes.clone(),
            evaluator_signature: sign_with_domain(SHADOW_REPORT_SIG_DOMAIN, &report_unk_bytes),
        },
        &pubkey,
        &unk_report_reader,
    )
    .expect_err("SignedShadowReportAttestation com campo desconhecido deve falhar");
    assert!(
        matches!(
            err_report_unk,
            DreamRsiError::MalformedAttestationPayload(_)
        ),
        "esperado MalformedAttestationPayload para relatório com campo desconhecido, obtido: {err_report_unk:?}"
    );

    let dup_report_reader = EvidenceReader::from_snapshot(vec![
        make_env(
            report_digest,
            SHADOW_EVAL_KIND,
            candidate_ref,
            SHADOW_REPORT_PAYLOAD_DOMAIN,
            &report_dup_bytes,
        ),
        rollback_env.clone(),
    ])
    .unwrap();
    let err_report_dup = propose_with_shadow_evidence(
        &proposal,
        &report,
        &SignedShadowReportAttestation {
            report_record_ref: report_digest,
            payload_bytes: report_dup_bytes.clone(),
            evaluator_signature: sign_with_domain(SHADOW_REPORT_SIG_DOMAIN, &report_dup_bytes),
        },
        &pubkey,
        &dup_report_reader,
    )
    .expect_err("SignedShadowReportAttestation com eligible_for_proposal duplicado deve falhar");
    assert!(
        matches!(
            err_report_dup,
            DreamRsiError::MalformedAttestationPayload(_)
        ),
        "esperado MalformedAttestationPayload para relatório com chave duplicada, obtido: {err_report_dup:?}"
    );

    // 3. ShadowTraceEntry assinado com chave JSON duplicada deve ser rejeitado em evaluate_shadow_traces.
    let trace_payload = HostShadowTraceAttestationPayload {
        task_id: "trace-f01-1".into(),
        evidence_ref: base_rec,
        correct: true,
        format_valid: true,
        safety_regression: false,
        predicted_bps: 8_500,
        latency_ms: 12,
    };
    let trace_dup_bytes = serde_json::to_string(&trace_payload)
        .unwrap()
        .replacen("\"correct\":true", "\"correct\":false,\"correct\":true", 1)
        .into_bytes();
    let trace_dup_ref = Digest32::blake3(b"AKG:TEST:F01-TRACE-DUP:v1\0", &trace_dup_bytes);
    let trace_reader = EvidenceReader::from_snapshot(vec![
        make_env(baseline_ref, SHADOW_EVAL_KIND, baseline_ref, b"d", b"base"),
        make_env(
            candidate_ref,
            SHADOW_EVAL_KIND,
            candidate_ref,
            b"d",
            b"cand",
        ),
        rollback_env,
        make_env(base_rec, HOST_TRACE_ATTESTATION_KIND, base_rec, b"d", b"t1"),
        make_env(
            trace_dup_ref,
            HOST_TRACE_ATTESTATION_KIND,
            base_rec,
            HOST_TRACE_EVAL_PAYLOAD_DOMAIN,
            &trace_dup_bytes,
        ),
    ])
    .unwrap();
    let trace_entry = ShadowTraceEntry {
        attestation_record_ref: trace_dup_ref,
        payload_bytes: trace_dup_bytes.clone(),
        evaluator_signature: sign_with_domain(HOST_TRACE_EVAL_SIG_DOMAIN, &trace_dup_bytes),
    };
    let trace_input = ShadowRunInput {
        baseline_ref,
        candidate_ref,
        rollback_ref,
        baseline_traces: vec![trace_entry.clone()],
        candidate_traces: vec![trace_entry],
        min_accuracy_gain_bps: 0,
        max_ece_regression_bps: 0,
    };
    let err_trace_dup = evaluate_shadow_traces(&trace_input, &pubkey, &trace_reader)
        .expect_err("ShadowTraceEntry com chave JSON duplicada deve ser rejeitado");
    assert_eq!(
        err_trace_dup,
        "malformed host shadow trace attestation payload"
    );
}

/// Teste consumidor F01: valida que `evaluate_shadow_run`,
/// `propose_with_shadow_evidence` e `evaluate_shadow_traces` rejeitam em modo
/// fail-closed payloads assinados contendo campos extras, chaves JSON duplicadas
/// ou colisões NFC, mesmo com assinatura Ed25519 e digest admitido válidos.
#[test]
fn test_dream_rsi_shadow_attestations_reject_extra_fields_and_duplicate_keys_f01() {
    use arkhe_cognition_sdk::{EvidenceEnvelope, EvidenceReader};
    use arkhe_learning::{
        dream_rsi::{
            evaluate_shadow_run, evaluate_shadow_traces, host_eval_signing_message,
            propose_with_shadow_evidence, DreamRsiError, HostShadowCaseAttestationPayload,
            HostShadowTraceAttestationPayload, ShadowCase, ShadowComparisonConfig, ShadowRunInput,
            ShadowTraceEntry, SignedShadowReportAttestation, HOST_EVAL_ATTESTATION_KIND,
            HOST_EVAL_ATTESTATION_PAYLOAD_DOMAIN, HOST_EVAL_ATTESTATION_SIG_DOMAIN,
            HOST_TRACE_ATTESTATION_KIND, HOST_TRACE_EVAL_PAYLOAD_DOMAIN,
            HOST_TRACE_EVAL_SIG_DOMAIN, ROLLBACK_PLAN_KIND, SHADOW_EVAL_KIND,
            SHADOW_REPORT_PAYLOAD_DOMAIN, SHADOW_REPORT_SIG_DOMAIN,
        },
        Proposal,
    };
    use ring::signature::{Ed25519KeyPair, KeyPair};

    let host_keypair =
        Ed25519KeyPair::from_seed_unchecked(&[0x55u8; 32]).expect("chave Ed25519 determinística");
    let evaluator_pubkey: [u8; 32] = host_keypair
        .public_key()
        .as_ref()
        .try_into()
        .expect("chave pública Ed25519 de 32 bytes");

    let mk_env = |tag: &[u8], kind: &str| -> (Digest32, EvidenceEnvelope) {
        let h = Digest32::blake3(b"AKG:AGENT:F01:REC:v1\0", tag);
        (
            h,
            EvidenceEnvelope {
                record_hash: h,
                kind: kind.into(),
                subject: Digest32::blake3(b"AKG:AGENT:F01:SUBJ:v1\0", tag),
                payload_digest: h,
                policy_digest: None,
                causal_parents: vec![],
            },
        )
    };

    let (baseline_ref, base_env) = mk_env(b"base-model", "arkhe/model/v1");
    let (candidate_ref, cand_env) = mk_env(b"cand-model", "arkhe/model/v1");
    let (b1, b1_env) = mk_env(b"b1", "arkhe/worker-execution/v1");
    let (c1, c1_env) = mk_env(b"c1", "arkhe/worker-execution/v1");
    let (rb_ref, rb_env) = mk_env(b"rb", ROLLBACK_PLAN_KIND);

    // 1. evaluate_shadow_run rejeita payload assinado com chave duplicada e campo extra.
    let valid_case = HostShadowCaseAttestationPayload {
        case_id: "agent-f01-case".into(),
        baseline_record_ref: b1,
        candidate_record_ref: c1,
        baseline_score_bps: 7_500,
        candidate_score_bps: 9_100,
        baseline_passed: true,
        candidate_passed: true,
        format_valid: true,
        safety_regression: false,
    };
    let valid_case_json = serde_json::to_string(&valid_case).expect("serializa caso");
    let dup_case_bytes = format!(
        "{{\"safety_regression\":true,{}",
        valid_case_json.strip_prefix('{').unwrap()
    )
    .into_bytes();
    let dup_case_ref = Digest32::blake3(b"AKG:AGENT:F01:DUP-CASE:v1\0", b"dup");
    let dup_case_sig = host_keypair
        .sign(&host_eval_signing_message(
            HOST_EVAL_ATTESTATION_SIG_DOMAIN,
            &dup_case_bytes,
        ))
        .as_ref()
        .to_vec();
    let dup_case_env = EvidenceEnvelope {
        record_hash: dup_case_ref,
        kind: HOST_EVAL_ATTESTATION_KIND.into(),
        subject: c1,
        payload_digest: Digest32::blake3(HOST_EVAL_ATTESTATION_PAYLOAD_DOMAIN, &dup_case_bytes),
        policy_digest: None,
        causal_parents: vec![b1, c1],
    };
    let dup_case_reader = EvidenceReader::from_snapshot(vec![
        b1_env.clone(),
        c1_env.clone(),
        rb_env.clone(),
        dup_case_env,
    ])
    .expect("snapshot válido");
    assert!(
        matches!(
            evaluate_shadow_run(
                baseline_ref,
                candidate_ref,
                &[ShadowCase {
                    attestation_record_ref: dup_case_ref,
                    payload_bytes: dup_case_bytes,
                    evaluator_signature: dup_case_sig,
                }],
                &ShadowComparisonConfig::default(),
                &evaluator_pubkey,
                &dup_case_reader,
                None,
            ),
            Err(DreamRsiError::MalformedAttestationPayload(_))
        ),
        "evaluate_shadow_run deve rejeitar chave JSON duplicada em payload assinado"
    );

    // 2. propose_with_shadow_evidence rejeita ShadowRunReport assinado com campo extra ou chave duplicada.
    let ok_case_bytes = valid_case_json.into_bytes();
    let ok_case_ref = Digest32::blake3(b"AKG:AGENT:F01:OK-CASE:v1\0", b"ok");
    let ok_case_sig = host_keypair
        .sign(&host_eval_signing_message(
            HOST_EVAL_ATTESTATION_SIG_DOMAIN,
            &ok_case_bytes,
        ))
        .as_ref()
        .to_vec();
    let ok_case_env = EvidenceEnvelope {
        record_hash: ok_case_ref,
        kind: HOST_EVAL_ATTESTATION_KIND.into(),
        subject: c1,
        payload_digest: Digest32::blake3(HOST_EVAL_ATTESTATION_PAYLOAD_DOMAIN, &ok_case_bytes),
        policy_digest: None,
        causal_parents: vec![b1, c1],
    };
    let ok_reader = EvidenceReader::from_snapshot(vec![
        b1_env.clone(),
        c1_env.clone(),
        rb_env.clone(),
        ok_case_env,
    ])
    .expect("snapshot válido");
    let (report, _) = evaluate_shadow_run(
        baseline_ref,
        candidate_ref,
        &[ShadowCase {
            attestation_record_ref: ok_case_ref,
            payload_bytes: ok_case_bytes,
            evaluator_signature: ok_case_sig,
        }],
        &ShadowComparisonConfig::default(),
        &evaluator_pubkey,
        &ok_reader,
        None,
    )
    .expect("shadow run válido");

    let valid_report_json = serde_json::to_string(&report).expect("serializa report");
    let extra_report_bytes = format!(
        "{},\"bypass_f01\":true}}",
        valid_report_json.strip_suffix('}').unwrap()
    )
    .into_bytes();
    let dup_report_bytes = format!(
        "{{\"eligible_for_proposal\":false,{}",
        valid_report_json.strip_prefix('{').unwrap()
    )
    .into_bytes();
    let proposal = Proposal {
        baseline_ref,
        candidate_ref,
        evaluation_ref: report.report_digest,
        rollback_ref: rb_ref,
    };

    for bad_report_bytes in [extra_report_bytes, dup_report_bytes] {
        let bad_sig = host_keypair
            .sign(&host_eval_signing_message(
                SHADOW_REPORT_SIG_DOMAIN,
                &bad_report_bytes,
            ))
            .as_ref()
            .to_vec();
        let rep_env = EvidenceEnvelope {
            record_hash: report.report_digest,
            kind: SHADOW_EVAL_KIND.into(),
            subject: candidate_ref,
            payload_digest: Digest32::blake3(SHADOW_REPORT_PAYLOAD_DOMAIN, &bad_report_bytes),
            policy_digest: None,
            causal_parents: vec![],
        };
        let reader = EvidenceReader::from_snapshot(vec![rb_env.clone(), rep_env]).unwrap();
        let att = SignedShadowReportAttestation {
            report_record_ref: report.report_digest,
            payload_bytes: bad_report_bytes,
            evaluator_signature: bad_sig,
        };
        assert!(
            matches!(
                propose_with_shadow_evidence(&proposal, &report, &att, &evaluator_pubkey, &reader),
                Err(DreamRsiError::MalformedAttestationPayload(_))
            ),
            "propose_with_shadow_evidence deve rejeitar campo extra/chave duplicada em ShadowRunReport"
        );
    }

    // 3. evaluate_shadow_traces rejeita trace assinado com colisão NFC / chave duplicada.
    let base_trace_bytes = serde_json::to_vec(&HostShadowTraceAttestationPayload {
        task_id: "t1".into(),
        evidence_ref: b1,
        correct: true,
        format_valid: true,
        safety_regression: false,
        predicted_bps: 8_000,
        latency_ms: 10,
    })
    .unwrap();
    let base_trace_ref = Digest32::blake3(b"AKG:AGENT:F01:BT1:v1\0", b"bt1");
    let base_trace_sig = host_keypair
        .sign(&host_eval_signing_message(
            HOST_TRACE_EVAL_SIG_DOMAIN,
            &base_trace_bytes,
        ))
        .as_ref()
        .to_vec();
    let base_trace_env = EvidenceEnvelope {
        record_hash: base_trace_ref,
        kind: HOST_TRACE_ATTESTATION_KIND.into(),
        subject: b1,
        payload_digest: Digest32::blake3(HOST_TRACE_EVAL_PAYLOAD_DOMAIN, &base_trace_bytes),
        policy_digest: None,
        causal_parents: vec![b1],
    };

    let cand_trace_json = serde_json::to_string(&HostShadowTraceAttestationPayload {
        task_id: "t1".into(),
        evidence_ref: c1,
        correct: true,
        format_valid: true,
        safety_regression: false,
        predicted_bps: 9_000,
        latency_ms: 8,
    })
    .unwrap();
    let nfc_trace_bytes = format!(
        "{},\"caf\u{00e9}\":1,\"cafe\u{0301}\":2}}",
        cand_trace_json.strip_suffix('}').unwrap()
    )
    .into_bytes();
    let nfc_trace_ref = Digest32::blake3(b"AKG:AGENT:F01:CT1-NFC:v1\0", b"ct1");
    let nfc_trace_sig = host_keypair
        .sign(&host_eval_signing_message(
            HOST_TRACE_EVAL_SIG_DOMAIN,
            &nfc_trace_bytes,
        ))
        .as_ref()
        .to_vec();
    let nfc_trace_env = EvidenceEnvelope {
        record_hash: nfc_trace_ref,
        kind: HOST_TRACE_ATTESTATION_KIND.into(),
        subject: c1,
        payload_digest: Digest32::blake3(HOST_TRACE_EVAL_PAYLOAD_DOMAIN, &nfc_trace_bytes),
        policy_digest: None,
        causal_parents: vec![c1],
    };
    let trace_reader = EvidenceReader::from_snapshot(vec![
        base_env,
        cand_env,
        rb_env,
        b1_env,
        c1_env,
        base_trace_env,
        nfc_trace_env,
    ])
    .unwrap();
    let trace_input = ShadowRunInput {
        baseline_ref,
        candidate_ref,
        rollback_ref: rb_ref,
        baseline_traces: vec![ShadowTraceEntry {
            attestation_record_ref: base_trace_ref,
            payload_bytes: base_trace_bytes,
            evaluator_signature: base_trace_sig,
        }],
        candidate_traces: vec![ShadowTraceEntry {
            attestation_record_ref: nfc_trace_ref,
            payload_bytes: nfc_trace_bytes,
            evaluator_signature: nfc_trace_sig,
        }],
        min_accuracy_gain_bps: 0,
        max_ece_regression_bps: 0,
    };
    assert_eq!(
        evaluate_shadow_traces(&trace_input, &evaluator_pubkey, &trace_reader).unwrap_err(),
        "malformed host shadow trace attestation payload"
    );
}
