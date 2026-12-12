use ratatui::layout::Rect;
use ratatui::text::Line;
use ratatui::widgets::{Block, Borders, Row, Table};
use ratatui::Frame;

use crate::components::{badge_content, HashChip};
use crate::data::Gate;
use crate::theme::Palette;

pub fn render(frame: &mut Frame<'_>, area: Rect, gates: &[Gate]) {
    let rows: Vec<Row<'_>> = gates
        .iter()
        .map(|g| {
            let badge = badge_content(g.status);
            let hash_cell = match g.record_hash {
                Some(h) => HashChip::truncated(hex::encode(h)).render(),
                None => "\u{2014}".into(),
            };
            Row::new(vec![
                format!("Gate {}", g.id),
                format!("{} {}", badge.symbol, g.name),
                g.detail.clone(),
                hash_cell,
            ])
            .style(match g.status {
                crate::data::ArkheStatus::Verified => Palette::base(),
                crate::data::ArkheStatus::Failed => {
                    ratatui::style::Style::default().fg(Palette::FAILED)
                }
                _ => Palette::muted(),
            })
        })
        .collect();

    let table = Table::new(
        rows,
        [
            ratatui::layout::Constraint::Length(8),
            ratatui::layout::Constraint::Length(24),
            ratatui::layout::Constraint::Min(20),
            ratatui::layout::Constraint::Length(20),
        ],
    )
    .header(
        Row::new(vec![
            arkhe_l10n::t("tui.gates.col.id"),
            arkhe_l10n::t("tui.gates.col.gate"),
            arkhe_l10n::t("tui.gates.col.detail"),
            arkhe_l10n::t("tui.gates.col.record_hash"),
        ])
        .style(Palette::dim()),
    )
    .block(
        Block::default()
            .title(arkhe_l10n::t("tui.gates.title"))
            .borders(Borders::ALL)
            .border_style(Palette::border_hi())
            .style(Palette::base()),
    );

    frame.render_widget(table, area);
    let _ = Line::from("").style(Palette::base());
}
