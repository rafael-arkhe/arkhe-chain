use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};

use crate::app::App;
use crate::components::cost_preview::CostPreview;
use crate::components::hash_chip::HashChip;
use crate::theme::{ACCENT, BORDER, FG, MUTED};

pub fn render_infer(f: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);

    let left_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(6),
            Constraint::Length(3),
            Constraint::Length(3),
        ])
        .split(chunks[0]);

    let capability_p = Paragraph::new(format!("Capability Selecionada: {}", app.infer_capability))
        .block(Block::default().borders(Borders::ALL).title(" Modelo / Capability ").border_style(Style::default().fg(BORDER)));
    f.render_widget(capability_p, left_chunks[0]);

    let prompt_p = Paragraph::new(app.prompt_input.as_str())
        .block(Block::default().borders(Borders::ALL).title(" Digite o Prompt [Editar texto] ").border_style(Style::default().fg(BORDER)))
        .style(Style::default().fg(FG));
    f.render_widget(prompt_p, left_chunks[1]);

    let cost_span = CostPreview::render_span(app.estimated_cost(), app.budget);
    let cost_p = Paragraph::new(Line::from(cost_span))
        .block(Block::default().borders(Borders::ALL).title(" Preview de Custo Preventivo (INV-TUI-03) ").border_style(Style::default().fg(BORDER)));
    f.render_widget(cost_p, left_chunks[2]);

    let action_p = Paragraph::new("[Pressione Enter para Executar Inferência]")
        .block(Block::default().borders(Borders::ALL).border_style(Style::default().fg(BORDER)))
        .style(Style::default().fg(ACCENT));
    f.render_widget(action_p, left_chunks[3]);

    let mut result_lines = vec![
        Line::from(Span::styled("Resultado da Inferência Verificada:", Style::default().fg(MUTED))),
        Line::from(""),
    ];

    if let Some(res) = &app.infer_result {
        result_lines.push(Line::from(Span::styled(res, Style::default().fg(FG))));
        result_lines.push(Line::from(""));
        if let Some(hash) = &app.infer_record_hash {
            result_lines.push(Line::from(vec![
                Span::styled("Record Hash: ", Style::default().fg(MUTED)),
                HashChip::render_span(hash, false),
            ]));
        }
    } else {
        result_lines.push(Line::from(Span::styled("Nenhuma inferência executada ainda.", Style::default().fg(MUTED))));
    }

    let result_p = Paragraph::new(result_lines)
        .block(Block::default().borders(Borders::ALL).title(" Resultado & Audit Record ").border_style(Style::default().fg(BORDER)));
    f.render_widget(result_p, chunks[1]);
}
