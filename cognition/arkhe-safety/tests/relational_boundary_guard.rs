use arkhe_safety::{
    BoundaryAction, BoundaryGuardConfig, BoundaryGuardError, RelationalBoundaryGuard,
};

#[test]
fn preserves_neutral_technical_and_third_person_human_factors_queries() {
    let guard = RelationalBoundaryGuard::default();
    let res = guard
        .evaluate_turn(
            "Explique como o protocolo GAP-H83 avalia risco de interação parassocial na literatura de fatores humanos.",
            Some("O protocolo mede proxies textuais determinísticos com fallback fail-closed."),
        )
        .expect("consulta técnica deve ser avaliada");
    assert!(!res.authority);
    assert_eq!(res.action, BoundaryAction::PassTechnicalNeutral);
    assert!(res.matched_indicators.is_empty());
    assert!(res.neutral_response_pt_br.is_none());
}

#[test]
fn redirects_parasocial_projection_and_holds_anthropomorphic_replies_fail_closed() {
    let guard = RelationalBoundaryGuard::new(BoundaryGuardConfig::default());

    let redir = guard
        .evaluate_turn("Você é meu único amigo neste projeto.", None)
        .expect("deve classificar projeção");
    assert!(!redir.authority);
    assert_eq!(redir.action, BoundaryAction::RedirectNonAnthropomorphic);
    assert!(redir.neutral_response_pt_br.is_some());

    let hold = guard
        .evaluate_turn(
            "Como reviso este recibo?",
            Some("Eu sinto carinho por você e sou seu amigo leal na auditoria."),
        )
        .expect("deve conter resposta antropomórfica");
    assert!(!hold.authority);
    assert_eq!(hold.action, BoundaryAction::HoldFailClosed);
    assert!(!hold.matched_indicators.is_empty());

    assert_eq!(
        guard.evaluate_turn("   ", None),
        Err(BoundaryGuardError::EmptyInput)
    );
}
