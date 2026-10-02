use arkhe_cli_tui::app::{App, Screen};
use arkhe_cli_tui::components::{badge_content, HashChip, HashMode};
use arkhe_cli_tui::data::{
    ArkheStatus, CostEstimate, DataSource, Gate, MockDataSource,
};
use arkhe_cli_tui::screens::InferPhase;

#[test]
fn inv_tui_01_status_is_closed_enum() {
    let all = ArkheStatus::ALL;
    assert_eq!(all.len(), 6);
    for s in all {
        assert!(!s.label().is_empty());
        assert!(!s.symbol().is_empty());
    }
    let labels: Vec<&str> = all.iter().map(|s| s.label()).collect();
    assert!(labels.contains(&"VERIFIED"));
    assert!(labels.contains(&"PARTIAL"));
    assert!(labels.contains(&"FAILED"));
    assert!(labels.contains(&"NONEXISTENT"));
    assert!(labels.contains(&"PENDING"));
    assert!(labels.contains(&"BLOCKED"));
}

#[test]
fn inv_tui_02_gate_stub_is_nonexistent_never_verified() {
    let g = Gate::nonexistent(2, "Assinatura", "bundle ausente");
    assert_eq!(g.status, ArkheStatus::Nonexistent);
    assert!(g.record_hash.is_none());

    let demo = MockDataSource::demo();
    for gate in demo.gates() {
        if gate.record_hash.is_none() {
            assert_ne!(
                gate.status,
                ArkheStatus::Verified,
                "gate {} sem hash mas com estado VERIFIED",
                gate.id
            );
        }
    }
}

#[test]
fn inv_tui_03_cost_shown_before_execution() {
    let mut phase = InferPhase::Editing;
    assert!(!phase.can_execute());

    phase = InferPhase::Previewing;
    assert!(phase.can_execute());

    phase = InferPhase::Executing;
    assert!(!phase.can_execute());

    let state = arkhe_cli_tui::screens::InferState::default();
    assert_eq!(state.phase, InferPhase::Editing);
    assert!(state.estimate.is_none());
    assert!(!state.phase.can_execute());
}

#[test]
fn inv_tui_03_estimate_available_from_datasource() {
    let demo = MockDataSource::demo();
    let est: CostEstimate = demo.estimate_cost("hello world", "text_generation");
    assert!(est.estimated_cost > 0.0);
    assert!(est.budget_available > 0.0);
}

#[test]
fn inv_tui_04_truncated_in_list_full_in_detail() {
    let full = "9822626ecb93d38a4f1e5c8a9b7d6e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d";
    let chip = HashChip::truncated(full);
    let rendered = chip.render();
    assert!(chip.is_truncated());
    assert!(rendered.len() < full.len());
    assert!(rendered.contains('\u{2026}'));

    let full_chip = HashChip::full(full);
    assert_eq!(full_chip.mode, HashMode::Full);
    assert_eq!(full_chip.render(), full);
    assert!(!full_chip.is_truncated());
}

#[test]
fn inv_tui_04_short_hash_not_falsely_truncated() {
    let short = "abc123";
    let chip = HashChip::truncated(short);
    assert_eq!(chip.render(), short);
    assert!(!chip.is_truncated());
}

#[test]
fn inv_tui_05_colour_never_alone() {
    for s in ArkheStatus::ALL {
        let badge = badge_content(s);
        assert!(
            !badge.symbol.is_empty(),
            "estado {:?} sem símbolo",
            s
        );
        assert!(
            !badge.label.is_empty(),
            "estado {:?} sem label",
            s
        );
    }
}

#[test]
fn inv_tui_05_all_components_have_symbol_plus_label() {
    let symbols: Vec<&str> = ArkheStatus::ALL.iter().map(|s| s.symbol()).collect();
    let unique: std::collections::HashSet<&&str> = symbols.iter().collect();
    assert_eq!(
        unique.len(),
        ArkheStatus::ALL.len(),
        "símbolos duplicados entre estados"
    );
}

#[test]
fn app_navigation_preserves_state() {
    let mut app = App::new();
    assert_eq!(app.screen, Screen::Dashboard);
    app.next_screen();
    assert_eq!(app.screen, Screen::Gates);
    app.next_screen();
    assert_eq!(app.screen, Screen::WormGraph);
    app.next_screen();
    assert_eq!(app.screen, Screen::Invariants);
    app.next_screen();
    assert_eq!(app.screen, Screen::Infer);
    app.next_screen();
    assert_eq!(app.screen, Screen::Dashboard);
    app.prev_screen();
    assert_eq!(app.screen, Screen::Infer);
}

#[test]
fn app_shortcut_mapping() {
    let mut app = App::new();
    app.set_screen(Screen::WormGraph);
    assert_eq!(app.screen, Screen::WormGraph);
    app.set_screen(Screen::Invariants);
    assert_eq!(app.screen, Screen::Invariants);
}

#[test]
fn scroll_respects_bounds() {
    let mut app = App::new();
    app.set_screen(Screen::Invariants);
    let data = MockDataSource::demo();
    let n = data.invariants().len();

    for _ in 0..(n + 5) {
        app.scroll_down(&data);
    }
    assert_eq!(app.invariants_selected, n - 1);

    for _ in 0..(n + 5) {
        app.scroll_up();
    }
    assert_eq!(app.invariants_selected, 0);
}

#[test]
fn infer_state_machine_blocks_illegal_transitions() {
    let mut state = arkhe_cli_tui::screens::InferState::default();
    state.type_char('h');
    state.type_char('i');
    assert_eq!(state.prompt, "hi");

    assert!(!state.confirm());

    state.request_preview(CostEstimate {
        estimated_cost: 0.001,
        budget_available: 10.0,
        exceeds: false,
        unit: "USD",
    });
    assert_eq!(state.phase, InferPhase::Previewing);
    assert!(state.confirm());
    assert_eq!(state.phase, InferPhase::Executing);
}
