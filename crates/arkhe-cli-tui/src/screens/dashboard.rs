use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};
use ratatui::Frame;

use crate::components::render_status_badge;
use crate::data::GlobalState;
use crate::theme::Palette;

pub fn render(frame: &mut Frame<'_>, area: Rect, state: &GlobalState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(7),
            Constraint::Length(5),
            Constraint::Min(0),
        ])
        .split(area);

    render_verdict(frame, chunks[0], state);
    render_metrics(frame, chunks[1], state);
    render_footer(frame, chunks[2], state);
}

fn render_verdict(frame: &mut Frame<'_>, area: Rect, state: &GlobalState) {
    let block = Block::default()
        .title(arkhe_l10n::t("tui.dashboard.title.verdict"))
        .borders(Borders::ALL)
        .border_style(Palette::border_hi())
        .style(Palette::base());

    let inner = block.inner(area);
    frame.render_widget(block, area);

    let mut lines = Vec::new();
    lines.push(Line::from(""));
    let mut verdict = Vec::new();
    verdict.push(Span::raw("  "));
    verdict.extend(render_status_badge(state.status).spans);
    lines.push(Line::from(verdict));
    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled(arkhe_l10n::t("tui.dashboard.label.anchor"), Palette::dim()),
        Span::styled(
            state
                .trust_anchor
                .clone()
                .unwrap_or_else(|| arkhe_l10n::t("tui.dashboard.value.missing_parens").into()),
            Palette::accent(),
        ),
    ]));
    lines.push(Line::from(vec![
        Span::styled(arkhe_l10n::t("tui.dashboard.label.budget"), Palette::dim()),
        Span::styled(
            format!("{:.2} / {:.2}", state.budget_used, state.budget_total),
            if state.budget_exceeded() {
                Style::default().fg(Palette::FAILED)
            } else {
                Palette::base()
            },
        ),
    ]));

    frame.render_widget(Paragraph::new(lines), inner);
}

fn render_metrics(frame: &mut Frame<'_>, area: Rect, state: &GlobalState) {
    let block = Block::default()
        .title(arkhe_l10n::t("tui.dashboard.title.metrics"))
        .borders(Borders::ALL)
        .border_style(Palette::border())
        .style(Palette::base());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let lines = vec![
        Line::from(vec![
            Span::styled(arkhe_l10n::t("tui.dashboard.label.gates"), Palette::muted()),
            Span::raw(format!("{}/{}", state.gates_ok, state.gates_total)),
        ]),
        Line::from(vec![
            Span::styled(
                arkhe_l10n::t("tui.dashboard.label.invariants"),
                Palette::muted(),
            ),
            Span::raw(format!(
                "{}/{}",
                state.invariants_ok, state.invariants_total
            )),
        ]),
        Line::from(vec![
            Span::styled(
                arkhe_l10n::t("tui.dashboard.label.events"),
                Palette::muted(),
            ),
            Span::raw(state.events_total.to_string()),
        ]),
    ];

    frame.render_widget(Paragraph::new(lines), inner);
}

fn render_footer(frame: &mut Frame<'_>, area: Rect, state: &GlobalState) {
    let block = Block::default()
        .title(arkhe_l10n::t("tui.dashboard.title.state"))
        .borders(Borders::ALL)
        .border_style(Palette::border())
        .style(Palette::base());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let anchor_present = state.trust_anchor.is_some();
    let lines = vec![
        Line::from(vec![
            Span::styled(
                arkhe_l10n::t("tui.dashboard.label.trust_anchor"),
                Palette::muted(),
            ),
            if anchor_present {
                Span::styled(
                    arkhe_l10n::t("tui.dashboard.value.configured"),
                    Style::default().fg(Palette::VERIFIED),
                )
            } else {
                Span::styled(
                    arkhe_l10n::t("tui.dashboard.value.missing"),
                    Style::default().fg(Palette::FAILED),
                )
            },
        ]),
        Line::from(vec![
            Span::styled(
                arkhe_l10n::t("tui.dashboard.label.budget_state"),
                Palette::muted(),
            ),
            if state.budget_exceeded() {
                Span::styled(
                    arkhe_l10n::t("tui.dashboard.value.exceeded"),
                    Style::default().fg(Palette::FAILED),
                )
            } else {
                Span::styled(
                    arkhe_l10n::t("tui.dashboard.value.ok"),
                    Style::default().fg(Palette::VERIFIED),
                )
            },
        ]),
    ];

    frame.render_widget(Paragraph::new(lines), inner);
}
