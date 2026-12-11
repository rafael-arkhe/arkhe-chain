use ratatui::layout::Rect;
use ratatui::widgets::{Block, Borders, Row, Table};
use ratatui::Frame;

use crate::components::HashChip;
use crate::data::WormEvent;
use crate::theme::Palette;

pub fn render(frame: &mut Frame<'_>, area: Rect, events: &[WormEvent], selected: usize) {
    let rows: Vec<Row<'_>> = events
        .iter()
        .enumerate()
        .map(|(i, e)| {
            let style = if i == selected {
                Palette::selected()
            } else {
                Palette::base()
            };
            Row::new(vec![
                format!("#{}", e.sequence),
                e.kind.code().to_string(),
                e.summary.clone(),
                HashChip::truncated(e.cid.clone()).render(),
            ])
            .style(style)
        })
        .collect();

    let table = Table::new(
        rows,
        [
            ratatui::layout::Constraint::Length(8),
            ratatui::layout::Constraint::Length(14),
            ratatui::layout::Constraint::Min(30),
            ratatui::layout::Constraint::Length(28),
        ],
    )
    .header(
        Row::new(vec![
            arkhe_l10n::t("tui.wormgraph.col.seq"),
            arkhe_l10n::t("tui.wormgraph.col.kind"),
            arkhe_l10n::t("tui.wormgraph.col.summary"),
            arkhe_l10n::t("tui.wormgraph.col.cid"),
        ])
        .style(Palette::dim()),
    )
    .block(
        Block::default()
            .title(arkhe_l10n::t("tui.wormgraph.title"))
            .borders(Borders::ALL)
            .border_style(Palette::border_hi())
            .style(Palette::base()),
    );

    frame.render_widget(table, area);
}

pub fn render_detail(frame: &mut Frame<'_>, area: Rect, event: &WormEvent) {
    let block = Block::default()
        .title(arkhe_l10n::t("tui.wormgraph.detail.title"))
        .borders(Borders::ALL)
        .border_style(Palette::border_hi())
        .style(Palette::surface());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let cid_full = HashChip::full(event.cid.clone()).render();
    let mut lines = vec![
        ratatui::text::Line::from(vec![
            ratatui::text::Span::styled(
                arkhe_l10n::t("tui.wormgraph.detail.seq"),
                Palette::dim(),
            ),
            ratatui::text::Span::raw(event.sequence.to_string()),
        ]),
        ratatui::text::Line::from(vec![
            ratatui::text::Span::styled(
                arkhe_l10n::t("tui.wormgraph.detail.kind"),
                Palette::dim(),
            ),
            ratatui::text::Span::styled(event.kind.code().to_string(), Palette::accent()),
        ]),
        ratatui::text::Line::from(vec![
            ratatui::text::Span::styled(
                arkhe_l10n::t("tui.wormgraph.detail.cid"),
                Palette::dim(),
            ),
            ratatui::text::Span::raw(cid_full),
        ]),
        ratatui::text::Line::from(vec![
            ratatui::text::Span::styled(
                arkhe_l10n::t("tui.wormgraph.detail.summary"),
                Palette::dim(),
            ),
            ratatui::text::Span::raw(event.summary.clone()),
        ]),
    ];
    if let Some(p) = &event.payload_hex {
        lines.push(ratatui::text::Line::from(vec![
            ratatui::text::Span::styled(
                arkhe_l10n::t("tui.wormgraph.detail.payload"),
                Palette::dim(),
            ),
        ]));
        lines.push(ratatui::text::Line::from(format!("  {p}")));
    }

    frame.render_widget(ratatui::widgets::Paragraph::new(lines), inner);
}
