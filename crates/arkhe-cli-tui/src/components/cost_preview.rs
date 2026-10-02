use ratatui::style::Style;
use ratatui::text::{Line, Span};

use crate::data::CostEstimate;
use crate::theme::Palette;

#[derive(Debug, Clone)]
pub struct CostPreviewContent {
    pub line: Line<'static>,
    pub exceeds: bool,
}

pub fn render_cost_preview(estimate: &CostEstimate) -> CostPreviewContent {
    let (symbol, colour) = if estimate.exceeds {
        ("\u{2717}", Palette::FAILED)
    } else {
        ("\u{2713}", Palette::VERIFIED)
    };

    let text = format!(
        "Custo: {:.6} {} / {:.2} disponível",
        estimate.estimated_cost, estimate.unit, estimate.budget_available
    );

    let line = Line::from(vec![
        Span::styled(symbol.to_string(), Style::default().fg(colour)),
        Span::raw(" "),
        Span::styled(
            text,
            Style::default().fg(if estimate.exceeds {
                Palette::FAILED
            } else {
                Palette::MUTED
            }),
        ),
    ]);

    CostPreviewContent {
        line,
        exceeds: estimate.exceeds,
    }
}
