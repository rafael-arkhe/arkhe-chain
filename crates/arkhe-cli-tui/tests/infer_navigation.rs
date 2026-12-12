use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

use arkhe_cli_tui::app::{App, Screen};
use arkhe_cli_tui::data::MockDataSource;
use arkhe_cli_tui::runner::{draw, handle_key, status_bar_hints};
use arkhe_cli_tui::screens::infer::action_hints;
use arkhe_cli_tui::screens::{InferPhase, InferState};

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

#[test]
fn tab_and_backtab_switch_screens_from_infer() {
    let data = MockDataSource::demo();
    let mut app = App::new();
    let mut infer = InferState::default();
    app.set_screen(Screen::Infer);

    // Tab wraps from Infer -> Dashboard without quitting
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Tab));
    assert_eq!(app.screen, Screen::Dashboard);
    assert!(!app.should_quit);

    // Back to Infer, then Shift+Tab (BackTab) moves to Invariants
    app.set_screen(Screen::Infer);
    handle_key(
        &mut app,
        &mut infer,
        &data,
        KeyEvent::new(KeyCode::BackTab, KeyModifiers::SHIFT),
    );
    assert_eq!(app.screen, Screen::Invariants);
    assert!(!app.should_quit);
}

#[test]
fn esc_never_terminates_app_from_infer_editing_or_other_phases() {
    let data = MockDataSource::demo();
    let mut app = App::new();
    let mut infer = InferState::default();
    app.set_screen(Screen::Infer);

    // Type a prompt while in Editing
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('h')));
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('i')));
    assert_eq!(infer.prompt, "hi");
    assert_eq!(infer.phase, InferPhase::Editing);

    // Esc in Editing returns to Dashboard and MUST NOT quit
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Esc));
    assert_eq!(app.screen, Screen::Dashboard);
    assert!(!app.should_quit);

    // Move back to Infer, enter Previewing, then Esc resets to Editing without quitting
    app.set_screen(Screen::Infer);
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Enter));
    assert_eq!(infer.phase, InferPhase::Previewing);

    handle_key(&mut app, &mut infer, &data, key(KeyCode::Esc));
    assert_eq!(app.screen, Screen::Infer);
    assert_eq!(infer.phase, InferPhase::Editing);
    assert!(infer.prompt.is_empty());
    assert!(!app.should_quit);

    // Done phase: Esc resets to Editing without quitting
    infer.phase = InferPhase::Done;
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Esc));
    assert_eq!(infer.phase, InferPhase::Editing);
    assert!(!app.should_quit);

    // Failed phase: Esc resets to Editing without quitting
    infer.phase = InferPhase::Failed;
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Esc));
    assert_eq!(infer.phase, InferPhase::Editing);
    assert!(!app.should_quit);
}

#[test]
fn infer_hints_match_key_routing_and_never_advertise_esc_quit() {
    let status_hint = status_bar_hints(Screen::Infer);
    assert!(
        status_hint.contains("Tab") && status_hint.contains("Esc"),
        "status bar hint should advertise Tab and Esc: {status_hint}"
    );
    assert!(
        !status_hint.to_lowercase().contains("sair")
            && !status_hint.to_lowercase().contains("quit"),
        "Screen::Infer status bar hint must not claim Esc quits: {status_hint}"
    );

    for phase in [
        InferPhase::Editing,
        InferPhase::Previewing,
        InferPhase::Done,
        InferPhase::Failed,
    ] {
        let hint = action_hints(phase);
        assert!(
            hint.contains("Tab"),
            "action hint for {phase:?} should advertise Tab: {hint}"
        );
        assert!(
            !hint.to_lowercase().contains("sair") && !hint.to_lowercase().contains("quit"),
            "action hint for {phase:?} must not claim Esc quits: {hint}"
        );
    }

    // Render full Infer frame via TestBackend to verify hints appear on screen
    let data = MockDataSource::demo();
    let mut app = App::new();
    app.set_screen(Screen::Infer);
    let infer = InferState::default();
    let backend = TestBackend::new(120, 30);
    let mut terminal = Terminal::new(backend).expect("test terminal");
    terminal
        .draw(|f| draw(f, &app, &infer, &data))
        .expect("draw infer screen");
    let buffer = terminal.backend().buffer();
    let rendered: String = buffer.content().iter().map(|c| c.symbol()).collect();
    assert!(rendered.contains("Tab"));
    assert!(rendered.contains("Esc"));
}
