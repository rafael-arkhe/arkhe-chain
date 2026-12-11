use ratatui::layout::{Constraint, Rect};
use ratatui::widgets::{Block, Borders, Row, Table};
use ratatui::Frame;

use crate::components::badge_content;
use crate::data::Invariant;
use crate::theme::Palette;

pub fn render(frame: &mut Frame<'_>, area: Rect, invariants: &[Invariant], selected: usize) {
    let rows: Vec<Row<'_>> = invariants
        .iter()
        .enumerate()
        .map(|(i, inv)| {
            let badge = badge_content(inv.status);
            let style = if i == selected {
                Palette::selected()
            } else {
                Palette::base()
            };
            Row::new(vec![
                inv.id.clone(),
                inv.statement.clone(),
                inv.category.code().to_string(),
                format!("{} {}", badge.symbol, badge.label),
            ])
            .style(style)
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(14),
            Constraint::Min(40),
            Constraint::Length(8),
            Constraint::Length(16),
        ],
    )
    .header(
        Row::new(vec![
            arkhe_l10n::t("tui.invariants.col.id"),
            arkhe_l10n::t("tui.invariants.col.statement"),
            arkhe_l10n::t("tui.invariants.col.category"),
            arkhe_l10n::t("tui.invariants.col.status"),
        ])
        .style(Palette::dim()),
    )
    .block(
        Block::default()
            .title(arkhe_l10n::t("tui.invariants.title"))
            .borders(Borders::ALL)
            .border_style(Palette::border_hi())
            .style(Palette::base()),
    );

    frame.render_widget(table, area);
}

pub fn render_detail(frame: &mut Frame<'_>, area: Rect, inv: &Invariant) {
    let block = Block::default()
        .title(arkhe_l10n::t("tui.invariants.detail.title"))
        .borders(Borders::ALL)
        .border_style(Palette::border_hi())
        .style(Palette::surface());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let lines = vec![
        ratatui::text::Line::from(vec![
            ratatui::text::Span::styled(
                arkhe_l10n::t("tui.invariants.detail.id"),
                Palette::dim(),
            ),
            ratatui::text::Span::styled(inv.id.clone(), Palette::accent()),
        ]),
        ratatui::text::Line::from(vec![
            ratatui::text::Span::styled(
                arkhe_l10n::t("tui.invariants.detail.statement"),
                Palette::dim(),
            ),
            ratatui::text::Span::raw(inv.statement.clone()),
        ]),
        ratatui::text::Line::from(vec![
            ratatui::text::Span::styled(
                arkhe_l10n::t("tui.invariants.detail.falsifier"),
                Palette::dim(),
            ),
            ratatui::text::Span::styled(
                inv.falsifier.clone(),
                ratatui::style::Style::default().fg(Palette::PARTIAL),
            ),
        ]),
    ];

    frame.render_widget(ratatui::widgets::Paragraph::new(lines), inner);
}
