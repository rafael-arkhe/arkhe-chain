use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Style, Modifier};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Clear, Paragraph, Row, Table};

use crate::app::App;
use crate::components::status_badge::StatusBadge;
use crate::theme::{BORDER, BORDER_HI, FG, MUTED, SURFACE};

pub fn render_invariants(f: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(5)])
        .split(area);

    let filter_text = format!("Filtro (/): {}", app.invariant_filter);
    let filter_p = Paragraph::new(filter_text)
        .block(Block::default().borders(Borders::ALL).title(" Pesquisa de Invariantes ").border_style(Style::default().fg(BORDER)));
    f.render_widget(filter_p, chunks[0]);

    let header_cells = ["ID Invariante", "Enunciado", "Categoria", "Status"]
        .iter()
        .map(|h| Cell::from(*h).style(Style::default().fg(MUTED)));
    let header = Row::new(header_cells).height(1).bottom_margin(1);

    let filtered_invariants: Vec<_> = app.invariants
        .iter()
        .enumerate()
        .filter(|(_, inv)| {
            app.invariant_filter.is_empty()
                || inv.id.to_lowercase().contains(&app.invariant_filter.to_lowercase())
                || inv.statement.to_lowercase().contains(&app.invariant_filter.to_lowercase())
        })
        .collect();

    let rows = filtered_invariants.iter().map(|(idx, inv)| {
        let is_selected = *idx == app.selected_invariant_idx;
        let style = if is_selected {
            Style::default().bg(BORDER_HI).fg(FG).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(FG)
        };

        let status_span = StatusBadge::render_span(inv.status, true);

        Row::new(vec![
            Cell::from(inv.id.clone()),
            Cell::from(inv.statement.clone()),
            Cell::from(inv.category.clone()).style(Style::default().fg(MUTED)),
            Cell::from(status_span),
        ])
        .style(style)
    });

    let table = Table::new(
        rows,
        [
            Constraint::Length(15),
            Constraint::Length(40),
            Constraint::Length(18),
            Constraint::Min(15),
        ],
    )
    .header(header)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Tabela de Invariantes Verificáveis [Enter: Detalhe] ")
            .border_style(Style::default().fg(BORDER)),
    );

    f.render_widget(table, chunks[1]);

    if app.invariant_detail_expanded {
        if let Some(inv) = app.invariants.get(app.selected_invariant_idx) {
            let popup_area = crate::centered_rect(65, 50, area);
            f.render_widget(Clear, popup_area);

            let text = vec![
                Line::from(vec![
                    Span::styled("ID Invariante: ", Style::default().fg(MUTED)),
                    Span::styled(&inv.id, Style::default().fg(FG).add_modifier(Modifier::BOLD)),
                ]),
                Line::from(vec![
                    Span::styled("Status: ", Style::default().fg(MUTED)),
                    StatusBadge::render_span(inv.status, true),
                ]),
                Line::from(""),
                Line::from(Span::styled("Enunciado da Invariante:", Style::default().fg(MUTED))),
                Line::from(Span::styled(&inv.statement, Style::default().fg(FG))),
                Line::from(""),
                Line::from(Span::styled("Condição Falsificadora (INV-FAIL):", Style::default().fg(MUTED))),
                Line::from(Span::styled(&inv.falsifier, Style::default().fg(crate::theme::FAILED))),
                Line::from(""),
                Line::from(Span::styled("[Esc/Enter para fechar]", Style::default().fg(MUTED))),
            ];

            let popup = Paragraph::new(text)
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(" Falsificador da Invariante ")
                        .border_style(Style::default().fg(BORDER_HI)),
                )
                .style(Style::default().bg(SURFACE));

            f.render_widget(popup, popup_area);
        }
    }
}
