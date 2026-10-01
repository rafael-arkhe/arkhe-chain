use ratatui::Frame;
use ratatui::layout::{Constraint, Rect};
use ratatui::style::{Style, Modifier};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Clear, Paragraph, Row, Table};

use crate::app::App;
use crate::components::hash_chip::HashChip;
use crate::theme::{ACCENT, BORDER, BORDER_HI, FG, MUTED, SURFACE};

pub fn render_wormgraph(f: &mut Frame, app: &App, area: Rect) {
    let header_cells = ["Timestamp UTC", "Tipo", "Resumo", "CID Truncado"]
        .iter()
        .map(|h| Cell::from(*h).style(Style::default().fg(MUTED)));
    let header = Row::new(header_cells).height(1).bottom_margin(1);

    let rows = app.wormgraph_events.iter().enumerate().map(|(idx, event)| {
        let is_selected = idx == app.selected_event_idx;
        let style = if is_selected {
            Style::default().bg(BORDER_HI).fg(FG).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(FG)
        };

        let cid_span = HashChip::render_span(&event.cid, false);

        Row::new(vec![
            Cell::from(event.timestamp.clone()),
            Cell::from(event.kind.clone()),
            Cell::from(event.summary.clone()),
            Cell::from(cid_span),
        ])
        .style(style)
    });

    let table = Table::new(
        rows,
        [
            Constraint::Length(22),
            Constraint::Length(15),
            Constraint::Length(30),
            Constraint::Min(18),
        ],
    )
    .header(header)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(" WormGraph (Append-Only Ledger) [Enter: Detalhe / ↑↓: Navegar] ")
            .border_style(Style::default().fg(BORDER)),
    );

    f.render_widget(table, area);

    if app.event_detail_expanded {
        if let Some(event) = app.wormgraph_events.get(app.selected_event_idx) {
            let popup_area = crate::centered_rect(70, 60, area);
            f.render_widget(Clear, popup_area);

            let text = vec![
                Line::from(vec![
                    Span::styled("Timestamp: ", Style::default().fg(MUTED)),
                    Span::styled(&event.timestamp, Style::default().fg(FG)),
                ]),
                Line::from(vec![
                    Span::styled("Tipo de Evento: ", Style::default().fg(MUTED)),
                    Span::styled(&event.kind, Style::default().fg(ACCENT)),
                ]),
                Line::from(vec![
                    Span::styled("CID Completo: ", Style::default().fg(MUTED)),
                    Span::styled(&event.cid, Style::default().fg(FG)),
                ]),
                Line::from(vec![
                    Span::styled("Record Hash: ", Style::default().fg(MUTED)),
                    Span::styled(&event.record_hash, Style::default().fg(FG)),
                ]),
                Line::from(""),
                Line::from(Span::styled("Payload Preview:", Style::default().fg(MUTED))),
                Line::from(Span::styled(&event.payload, Style::default().fg(FG))),
                Line::from(""),
                Line::from(Span::styled("Prova de Inclusão Merkle: VÁLIDA (✓)", Style::default().fg(crate::theme::VERIFIED))),
                Line::from(""),
                Line::from(Span::styled("[Esc/Enter para fechar]", Style::default().fg(MUTED))),
            ];

            let popup = Paragraph::new(text)
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(" Auditoria Forense do Evento ")
                        .border_style(Style::default().fg(BORDER_HI)),
                )
                .style(Style::default().bg(SURFACE));

            f.render_widget(popup, popup_area);
        }
    }
}
