//! Teste consumidor/integração do contrato [`PreregisteredAblationContrast`] no
//! [`AcalMonitorService`].
//!
//! Valida em modo fail-closed que:
//! 1. Telemetria puramente passiva (sem condição ablatada) é rejeitada/rebaixada
//!    para `HIPÓTESE` sem mutar o estado do monitor.
//! 2. Contrastes com número de seeds abaixo de [`MIN_BASELINE_SEEDS`] são
//!    rejeitados/rebaixados para `HOLD` sem mutar o estado do monitor.
//! 3. Controles negativos sem separação estatística real (ex.: lesão no-op) e
//!    metadados com alegações proibidas de `Φ` ou consciência fenomenal são
//!    rejeitados/rebaixados para `HOLD`.
//! 4. Um par pré-registrado acoplado vs. ablatado em `>= MIN_BASELINE_SEEDS`
//!    seeds com separação estatística real emite veredito `SufficientSeparation`
//!    com rótulo `DERIVADO` (jamais `CONFIRMADO` sem atestação externa de hardware).

use arkhe_core::Digest32;
use arkhe_runtime::acal_monitor::{
    AblationContrastVerdict, AcalMonitor, AcalMonitorService, AcalRouteObservation,
    PreregisteredAblationContrast, MIN_BASELINE_SEEDS,
};

fn seed_digest(seed: usize) -> Digest32 {
    let label = format!("acal-ablation-contrast-seed-{seed:04}");
    Digest32::blake3(b"AKG:TEST:ACAL:CONTRAST:SEED:v1\0", label.as_bytes())
}

fn collect_coupled_route_observations(seed_count: usize) -> Vec<AcalRouteObservation> {
    (0..seed_count)
        .map(|seed| {
            let monitor = AcalMonitorService::new();
            let confidence_bps = Some(7_200u16.saturating_add(((seed * 97) % 1_800) as u16));
            monitor.observe_cognitive_route_step(
                "/v1/cognition/simulate",
                seed_digest(seed),
                confidence_bps,
            )
        })
        .collect()
}

fn collect_lesioned_metacognition_observations(seed_count: usize) -> Vec<AcalRouteObservation> {
    (0..seed_count)
        .map(|seed| {
            let monitor = AcalMonitorService::new();
            assert!(
                monitor.lesion_metacognition(),
                "lesion_metacognition deve aplicar ablação real na seed {seed}"
            );
            let confidence_bps = Some(7_200u16.saturating_add(((seed * 97) % 1_800) as u16));
            monitor.observe_cognitive_route_step(
                "/v1/cognition/simulate",
                seed_digest(seed),
                confidence_bps,
            )
        })
        .collect()
}

fn collect_lesioned_ast_observations(seed_count: usize) -> Vec<AcalRouteObservation> {
    (0..seed_count)
        .map(|seed| {
            let monitor = AcalMonitorService::new();
            assert!(
                monitor.lesion_attention_schema(),
                "lesion_attention_schema deve aplicar ablação real na seed {seed}"
            );
            let confidence_bps = Some(7_200u16.saturating_add(((seed * 97) % 1_800) as u16));
            monitor.observe_cognitive_route_step(
                "/v1/cognition/simulate",
                seed_digest(seed),
                confidence_bps,
            )
        })
        .collect()
}

#[test]
fn rejects_passive_telemetry_without_preregistered_multiseed_ablation_contrast() {
    let service = AcalMonitorService::new();
    let initial_snapshot = service.snapshot();

    // 1. Telemetria puramente passiva (sem condição ablatada) em >= MIN_BASELINE_SEEDS seeds:
    //    deve falhar fechado e jamais ultrapassar HIPÓTESE/HOLD.
    let coupled_observations = collect_coupled_route_observations(MIN_BASELINE_SEEDS);
    let passive_contrast = PreregisteredAblationContrast::from_route_observations(
        "acal-passive-only-v1",
        "metacognition",
        &coupled_observations,
        None,
    );
    let passive_verdict = service.evaluate_ablation_contrast(&passive_contrast);
    assert!(
        matches!(
            passive_verdict,
            AblationContrastVerdict::NoAblationControl {
                observed_coupled,
                ..
            } if observed_coupled == MIN_BASELINE_SEEDS
        ),
        "telemetria passiva sem condição ablatada deve retornar NoAblationControl, obteve {passive_verdict:?}"
    );
    assert!(
        matches!(passive_verdict.tau_label(), "HIPÓTESE" | "HOLD"),
        "telemetria passiva nunca pode ultrapassar HIPÓTESE/HOLD, obteve {}",
        passive_verdict.tau_label()
    );
    assert!(passive_verdict.is_rejected_fail_closed());
    assert!(!passive_verdict.is_operational_evidence());
    assert!(passive_verdict.as_result().is_err());
    assert_eq!(
        service.snapshot(),
        initial_snapshot,
        "rejeição fail-closed não pode mutar o estado interno do AcalMonitorService"
    );

    // Também verifica construtor explícito `PreregisteredAblationContrast::passive`.
    let passive_samples: Vec<f64> = coupled_observations
        .iter()
        .map(|obs| obs.effective_noise)
        .collect();
    let explicit_passive = PreregisteredAblationContrast::passive(
        "acal-passive-samples-v1",
        "effective_noise",
        passive_samples,
    );
    let explicit_passive_verdict = service.evaluate_ablation_contrast(&explicit_passive);
    assert!(matches!(
        explicit_passive_verdict,
        AblationContrastVerdict::NoAblationControl { .. }
    ));
    assert_eq!(explicit_passive_verdict.tau_label(), "HIPÓTESE");

    // 2. Número de seeds abaixo de MIN_BASELINE_SEEDS (n = MIN_BASELINE_SEEDS - 1):
    //    deve falhar fechado com InsufficientSeeds e rebaixamento para HOLD.
    let lesioned_meta_observations =
        collect_lesioned_metacognition_observations(MIN_BASELINE_SEEDS);
    let underpowered_count = MIN_BASELINE_SEEDS - 1;
    let insufficient_contrast = PreregisteredAblationContrast::from_route_observations(
        "acal-underpowered-v1",
        "metacognition",
        &coupled_observations[..underpowered_count],
        Some(&lesioned_meta_observations[..underpowered_count]),
    );
    let insufficient_verdict = service.evaluate_ablation_contrast(&insufficient_contrast);
    assert!(
        matches!(
            insufficient_verdict,
            AblationContrastVerdict::InsufficientSeeds {
                observed_coupled,
                observed_ablated,
                required,
                ..
            } if observed_coupled == underpowered_count
                && observed_ablated == underpowered_count
                && required == MIN_BASELINE_SEEDS
        ),
        "n < MIN_BASELINE_SEEDS deve retornar InsufficientSeeds, obteve {insufficient_verdict:?}"
    );
    assert!(
        matches!(insufficient_verdict.tau_label(), "HIPÓTESE" | "HOLD"),
        "contraste com seeds insuficientes deve rebaixar para HIPÓTESE/HOLD, obteve {}",
        insufficient_verdict.tau_label()
    );
    assert!(insufficient_verdict.is_rejected_fail_closed());
    assert_eq!(
        service.snapshot(),
        initial_snapshot,
        "rejeição por seeds insuficientes não pode mutar o estado do AcalMonitorService"
    );

    // 3. Controle negativo (lesão no-op): >= MIN_BASELINE_SEEDS seeds sem separação estatística real
    //    deve falhar fechado com NoSignificantSeparation e rebaixamento para HOLD.
    let noop_lesion_contrast = PreregisteredAblationContrast::from_route_observations(
        "acal-noop-lesion-negative-control-v1",
        "metacognition",
        &coupled_observations,
        Some(&coupled_observations),
    );
    let noop_verdict = service.evaluate_ablation_contrast(&noop_lesion_contrast);
    assert!(
        matches!(
            noop_verdict,
            AblationContrastVerdict::NoSignificantSeparation { .. }
        ),
        "lesão no-op sem separação real deve retornar NoSignificantSeparation, obteve {noop_verdict:?}"
    );
    assert_eq!(noop_verdict.tau_label(), "HOLD");
    assert!(noop_verdict.is_rejected_fail_closed());

    // 4. Disciplina τ: rejeita fail-closed qualquer contrato que alegue Φ ou consciência fenomenal.
    let prohibited_phi_contrast = PreregisteredAblationContrast::paired(
        "acal-invalid-phi-protocol",
        "metacognition",
        "iit_phi",
        coupled_observations
            .iter()
            .map(|o| o.effective_noise)
            .collect(),
        lesioned_meta_observations
            .iter()
            .map(|o| o.effective_noise)
            .collect(),
    );
    let phi_verdict = service.evaluate_ablation_contrast(&prohibited_phi_contrast);
    assert!(
        matches!(
            phi_verdict,
            AblationContrastVerdict::NoSignificantSeparation { .. }
        ),
        "alegação de Φ deve ser rejeitada fail-closed, obteve {phi_verdict:?}"
    );
    assert_eq!(phi_verdict.tau_label(), "HOLD");

    // 5. Contraste multi-seed pré-registrado válido (acoplado vs. lesion_metacognition em >= MIN_BASELINE_SEEDS):
    //    deve emitir SufficientSeparation com veredito DERIVADO (jamais CONFIRMADO sem hardware externo).
    let valid_meta_contrast = PreregisteredAblationContrast::from_route_observations(
        "acal-gwt-hot-metacognition-contrast-v1",
        "metacognition",
        &coupled_observations,
        Some(&lesioned_meta_observations),
    );
    let monitor_port: &dyn AcalMonitor = &service;
    let meta_verdict = monitor_port.evaluate_ablation_contrast(&valid_meta_contrast);
    match &meta_verdict {
        AblationContrastVerdict::SufficientSeparation {
            seed_count,
            coupled_mean,
            ablated_mean,
            welch_t_statistic,
            p_value_upper_bound,
            tau_label,
            ..
        } => {
            assert!(*seed_count >= MIN_BASELINE_SEEDS);
            assert!(
                ablated_mean > coupled_mean,
                "lesion_metacognition deve amplificar effective_noise (ablated={ablated_mean}, coupled={coupled_mean})"
            );
            assert!(welch_t_statistic.is_finite() && *welch_t_statistic > 0.0);
            assert!(
                *p_value_upper_bound < 0.05,
                "separação estatística deve satisfazer p < 0.05, obteve {p_value_upper_bound}"
            );
            assert_eq!(
                tau_label, "DERIVADO",
                "contraste em memória deve emitir teto epistêmico DERIVADO"
            );
            assert_ne!(
                tau_label, "CONFIRMADO",
                "sem atestação externa de hardware o veredito jamais pode ser CONFIRMADO"
            );
        }
        other => panic!(
            "esperava SufficientSeparation para contraste pré-registrado acoplado vs. lesion_metacognition, obteve {other:?}"
        ),
    }
    assert!(meta_verdict.is_operational_evidence());
    assert!(meta_verdict.as_result().is_ok());

    // 6. Contraste multi-seed pré-registrado válido para Attention Schema (lesion_attention_schema):
    //    também valida separação real em erro de calibração de foco e respeita teto DERIVADO.
    let lesioned_ast_observations = collect_lesioned_ast_observations(MIN_BASELINE_SEEDS);
    let valid_ast_contrast = PreregisteredAblationContrast::from_route_observations(
        "acal-ast-focus-calibration-contrast-v1",
        "attention_schema",
        &coupled_observations,
        Some(&lesioned_ast_observations),
    );
    let ast_verdict = service.evaluate_ablation_contrast(&valid_ast_contrast);
    match &ast_verdict {
        AblationContrastVerdict::SufficientSeparation {
            seed_count,
            coupled_mean,
            ablated_mean,
            p_value_upper_bound,
            tau_label,
            ..
        } => {
            assert!(*seed_count >= MIN_BASELINE_SEEDS);
            assert!(
                ablated_mean > coupled_mean,
                "lesion_attention_schema deve ampliar erro de calibração de foco (ablated={ablated_mean}, coupled={coupled_mean})"
            );
            assert!(*p_value_upper_bound < 0.05);
            assert_eq!(tau_label, "DERIVADO");
            assert_ne!(tau_label, "CONFIRMADO");
        }
        other => panic!(
            "esperava SufficientSeparation para contraste pré-registrado acoplado vs. lesion_attention_schema, obteve {other:?}"
        ),
    }
}
