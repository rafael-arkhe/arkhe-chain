use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Style, Modifier};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};

use crate::app::App;
use crate::components::status_badge::StatusBadge;
use crate::theme::{BORDER, FG, MUTED, SURFACE};

pub fn render_dashboard(f: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4),
            Constraint::Length(8),
            Constraint::Min(3),
        ])
        .split(area);

    let status_span = StatusBadge::render_span(app.global_status, true);
    let status_p = Paragraph::new(Line::from(vec![
        Span::raw("Estado Global do Sistema: "),
        status_span,
    ]))
    .block(Block::default().borders(Borders::ALL).title(" ARKHE OS ").border_style(Style::default().fg(BORDER)));
    f.render_widget(status_p, chunks[0]);

    let info_text = vec![
        Line::from(vec![
            Span::styled("Âncora de Confiança: ", Style::default().fg(MUTED)),
            Span::styled(app.anchor_did.clone(), Style::default().fg(FG).add_modifier(Modifier::BOLD)),
        ]),
        Line::from(vec![
            Span::styled("Orçamento Disponível: ", Style::default().fg(MUTED)),
            Span::styled(format!("${:.2} / ${:.2}", app.current_cost, app.budget), Style::default().fg(FG)),
        ]),
        Line::from(vec![
            Span::styled("Última Verificação: ", Style::default().fg(MUTED)),
            Span::styled("há 2 min", Style::default().fg(FG)),
        ]),
    ];

    let info_p = Paragraph::new(info_text)
        .block(Block::default().borders(Borders::ALL).title(" Informações de Execução ").border_style(Style::default().fg(BORDER)))
        .style(Style::default().bg(SURFACE));
    f.render_widget(info_p, chunks[1]);

    let summary_text = vec![
        Line::from(format!("Gates Verificados: {}/4", app.gates.iter().filter(|g| g.status == crate::theme::ArkheStatus::Verified).count())),
        Line::from(format!("Invariantes Ativas: {}/{}", app.invariants.iter().filter(|i| i.status == crate::theme::ArkheStatus::Verified).count(), app.invariants.len())),
        Line::from(format!("Eventos Gravados no WormGraph: {}", app.wormgraph_events.len())),
    ];
    let summary_p = Paragraph::new(summary_text)
        .block(Block::default().borders(Borders::ALL).title(" Métricas Resumidas ").border_style(Style::default().fg(BORDER)));
    f.render_widget(summary_p, chunks[2]);
}
