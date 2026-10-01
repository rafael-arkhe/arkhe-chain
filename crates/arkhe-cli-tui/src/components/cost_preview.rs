use ratatui::style::Style;
use ratatui::text::Span;
use crate::theme::{FAILED, VERIFIED};

pub struct CostPreview;

impl CostPreview {
    pub fn render_span(cost: f64, budget: f64) -> Span<'static> {
        let exceeds = cost > budget;
        let color = if exceeds { FAILED } else { VERIFIED };
        let text = format!("Custo estimado: ${:.2} / Orçamento: ${:.2}", cost, budget);
        Span::styled(text, Style::default().fg(color))
    }
}
