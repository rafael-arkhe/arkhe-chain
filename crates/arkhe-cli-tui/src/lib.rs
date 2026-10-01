pub mod theme;
pub mod components;
pub mod screens;
pub mod app;

use std::io;
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Style, Modifier};
use ratatui::text::Span;
use ratatui::widgets::{Block, Borders, Tabs};

use crate::app::{App, CurrentScreen};
use crate::theme::{ACCENT, BORDER, BORDER_HI, MUTED};

pub fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(popup_layout[1])[1]
}

pub fn run_tui_app<B: ratatui::backend::Backend>(
    terminal: &mut ratatui::Terminal<B>,
    mut app: App,
) -> io::Result<()> {
    loop {
        terminal.draw(|f| render_ui(f, &mut app))?;

        if let Event::Key(key) = event::read()? {
            if key.kind != KeyEventKind::Press {
                continue;
            }

            match app.current_screen {
                CurrentScreen::Dashboard => match key.code {
                    KeyCode::Char('1') => app.current_screen = CurrentScreen::Gates,
                    KeyCode::Char('2') => app.current_screen = CurrentScreen::WormGraph,
                    KeyCode::Char('3') => app.current_screen = CurrentScreen::Invariants,
                    KeyCode::Char('4') => app.current_screen = CurrentScreen::Infer,
                    KeyCode::Char('q') | KeyCode::Esc => return Ok(()),
                    _ => {}
                },
                CurrentScreen::Gates => match key.code {
                    KeyCode::Char('0') => app.current_screen = CurrentScreen::Dashboard,
                    KeyCode::Char('2') => app.current_screen = CurrentScreen::WormGraph,
                    KeyCode::Char('3') => app.current_screen = CurrentScreen::Invariants,
                    KeyCode::Char('4') => app.current_screen = CurrentScreen::Infer,
                    KeyCode::Char('q') | KeyCode::Esc => app.current_screen = CurrentScreen::Dashboard,
                    _ => {}
                },
                CurrentScreen::WormGraph => {
                    if app.event_detail_expanded {
                        match key.code {
                            KeyCode::Esc | KeyCode::Enter => app.event_detail_expanded = false,
                            _ => {}
                        }
                    } else {
                        match key.code {
                            KeyCode::Char('0') => app.current_screen = CurrentScreen::Dashboard,
                            KeyCode::Char('1') => app.current_screen = CurrentScreen::Gates,
                            KeyCode::Char('3') => app.current_screen = CurrentScreen::Invariants,
                            KeyCode::Char('4') => app.current_screen = CurrentScreen::Infer,
                            KeyCode::Down => {
                                if app.selected_event_idx + 1 < app.wormgraph_events.len() {
                                    app.selected_event_idx += 1;
                                }
                            }
                            KeyCode::Up => {
                                if app.selected_event_idx > 0 {
                                    app.selected_event_idx -= 1;
                                }
                            }
                            KeyCode::Enter => {
                                app.event_detail_expanded = true;
                            }
                            KeyCode::Char('q') | KeyCode::Esc => app.current_screen = CurrentScreen::Dashboard,
                            _ => {}
                        }
                    }
                }
                CurrentScreen::Invariants => {
                    if app.invariant_detail_expanded {
                        match key.code {
                            KeyCode::Esc | KeyCode::Enter => app.invariant_detail_expanded = false,
                            _ => {}
                        }
                    } else {
                        match key.code {
                            KeyCode::Char('0') => app.current_screen = CurrentScreen::Dashboard,
                            KeyCode::Char('1') => app.current_screen = CurrentScreen::Gates,
                            KeyCode::Char('2') => app.current_screen = CurrentScreen::WormGraph,
                            KeyCode::Char('4') => app.current_screen = CurrentScreen::Infer,
                            KeyCode::Down => {
                                if app.selected_invariant_idx + 1 < app.invariants.len() {
                                    app.selected_invariant_idx += 1;
                                }
                            }
                            KeyCode::Up => {
                                if app.selected_invariant_idx > 0 {
                                    app.selected_invariant_idx -= 1;
                                }
                            }
                            KeyCode::Enter => {
                                app.invariant_detail_expanded = true;
                            }
                            KeyCode::Char('q') | KeyCode::Esc => app.current_screen = CurrentScreen::Dashboard,
                            _ => {}
                        }
                    }
                }
                CurrentScreen::Infer => match key.code {
                    KeyCode::Esc => app.current_screen = CurrentScreen::Dashboard,
                    KeyCode::Enter => {
                        app.execute_infer();
                    }
                    KeyCode::Backspace => {
                        app.prompt_input.pop();
                    }
                    KeyCode::Char(c) => {
                        app.prompt_input.push(c);
                    }
                    _ => {}
                },
            }
        }
    }
}

pub fn render_ui(f: &mut Frame, app: &mut App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(10)])
        .split(f.size());

    let titles = vec![
        "[0] Dashboard",
        "[1] Gates",
        "[2] WormGraph",
        "[3] Invariantes",
        "[4] Inferir",
    ];

    let selected_tab = match app.current_screen {
        CurrentScreen::Dashboard => 0,
        CurrentScreen::Gates => 1,
        CurrentScreen::WormGraph => 2,
        CurrentScreen::Invariants => 3,
        CurrentScreen::Infer => 4,
    };

    let tabs = Tabs::new(titles.into_iter().map(Span::raw).collect::<Vec<_>>())
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" ARKHE OS — CLI TUI ")
                .border_style(Style::default().fg(BORDER)),
        )
        .select(selected_tab)
        .style(Style::default().fg(MUTED))
        .highlight_style(Style::default().fg(ACCENT).add_modifier(Modifier::BOLD).bg(BORDER_HI));

    f.render_widget(tabs, chunks[0]);

    match app.current_screen {
        CurrentScreen::Dashboard => screens::dashboard::render_dashboard(f, app, chunks[1]),
        CurrentScreen::Gates => screens::gates::render_gates(f, app, chunks[1]),
        CurrentScreen::WormGraph => screens::wormgraph::render_wormgraph(f, app, chunks[1]),
        CurrentScreen::Invariants => screens::invariants::render_invariants(f, app, chunks[1]),
        CurrentScreen::Infer => screens::infer::render_infer(f, app, chunks[1]),
    }
}
