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

    let cost = format!("{:.6}", estimate.estimated_cost);
    let available = format!("{:.2}", estimate.budget_available);
    let text = arkhe_l10n::t_fmt(
        "tui.cost_preview.summary",
        &[
            ("cost", &cost),
            ("unit", estimate.unit),
            ("available", &available),
        ],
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
