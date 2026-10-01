use ratatui::Frame;
use ratatui::layout::{Constraint, Rect};
use ratatui::style::Style;
use ratatui::widgets::{Block, Borders, Cell, Row, Table};

use crate::app::App;
use crate::components::hash_chip::HashChip;
use crate::components::status_badge::StatusBadge;
use crate::theme::{BORDER, FG, MUTED};

pub fn render_gates(f: &mut Frame, app: &App, area: Rect) {
    let header_cells = ["Gate ID", "Nome", "Detalhe", "Record Hash", "Status"]
        .iter()
        .map(|h| Cell::from(*h).style(Style::default().fg(MUTED)));
    let header = Row::new(header_cells).height(1).bottom_margin(1);

    let rows = app.gates.iter().map(|gate| {
        let status_span = StatusBadge::render_span(gate.status, true);
        let hash_span = HashChip::render_span(&gate.record_hash, false);

        Row::new(vec![
            Cell::from(format!("[Gate {}]", gate.id)),
            Cell::from(gate.name.clone()).style(Style::default().fg(FG)),
            Cell::from(gate.detail.clone()).style(Style::default().fg(MUTED)),
            Cell::from(hash_span),
            Cell::from(status_span),
        ])
    });

    let table = Table::new(
        rows,
        [
            Constraint::Length(10),
            Constraint::Length(20),
            Constraint::Length(25),
            Constraint::Length(18),
            Constraint::Min(15),
        ],
    )
    .header(header)
    .block(Block::default().borders(Borders::ALL).title(" Pipeline de 4 Gates ").border_style(Style::default().fg(BORDER)));

    f.render_widget(table, area);
}
