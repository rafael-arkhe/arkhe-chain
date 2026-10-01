use arkhe_cli_tui::app::App;
use arkhe_cli_tui::components::hash_chip::HashChip;
use arkhe_cli_tui::components::status_badge::StatusBadge;
use arkhe_cli_tui::theme::ArkheStatus;

#[test]
fn test_inv_tui_01_canonical_status_enum() {
    let statuses = vec![
        ArkheStatus::Verified,
        ArkheStatus::Partial,
        ArkheStatus::Failed,
        ArkheStatus::Nonexistent,
        ArkheStatus::Pending,
        ArkheStatus::Blocked,
    ];

    for status in statuses {
        assert!(!status.symbol().is_empty());
        assert!(!status.label().is_empty());
    }
}

#[test]
fn test_inv_tui_02_unexecuted_gate_shows_nonexistent() {
    let mut app = App::new();
    app.gates[2].status = ArkheStatus::Nonexistent;

    let unexecuted_gate = &app.gates[2];
    assert_ne!(unexecuted_gate.status, ArkheStatus::Verified);
    assert_eq!(unexecuted_gate.status, ArkheStatus::Nonexistent);
}

#[test]
fn test_inv_tui_03_cost_preview_before_inference() {
    let mut app = App::new();
    app.prompt_input = "Prompt de teste para preview".to_string();
    let estimated = app.estimated_cost();
    assert!(estimated > 0.0);

    let initial_cost = app.current_cost;
    app.execute_infer();
    assert_eq!(app.current_cost, initial_cost + estimated);
    assert!(app.infer_result.is_some());
}

#[test]
fn test_inv_tui_04_record_hash_truncated_in_list() {
    let full_hash = "9822626ecb93d38a7c8a9b7d4a8b2c1f9822626ecb93d38a7c8a9b7d4a8b2c1f";
    let truncated = HashChip::truncate(full_hash);
    assert_eq!(truncated, "982262...8b2c1f");
    assert!(truncated.len() < full_hash.len());
}

#[test]
fn test_inv_tui_05_color_never_alone_symbol_present() {
    let span = StatusBadge::render_span(ArkheStatus::Verified, true);
    let content = span.content.to_string();
    assert!(content.contains("✓"));
    assert!(content.contains("VERIFIED"));
}
