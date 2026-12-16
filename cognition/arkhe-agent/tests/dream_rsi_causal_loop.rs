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
    evaluate_causal_dream_rsi_ablation, validate_causal_dream_rsi_gates, BftAdmissionGateInput,
    CausalDreamRsiAblationReport, CausalDreamRsiConfig, CausalDreamRsiError, CausalDreamRsiLoop,
    CausalDreamRsiStepOutcome, DeterministicCausalDreamRsiLoop, SmtCertificationGateInput,
    CANONICAL_CAUSAL_DREAM_RSI_SEEDS, CAUSAL_DREAM_RSI_TAU_DERIVADO, MIN_CAUSAL_DREAM_RSI_SEEDS,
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
