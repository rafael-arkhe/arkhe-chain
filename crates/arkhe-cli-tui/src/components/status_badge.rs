use ratatui::style::{Style, Modifier};
use ratatui::text::Span;
use crate::theme::ArkheStatus;

pub struct StatusBadge;

impl StatusBadge {
    pub fn render_span(status: ArkheStatus, show_label: bool) -> Span<'static> {
        let text = if show_label {
            format!("{} {}", status.symbol(), status.label())
        } else {
            status.symbol().to_string()
        };

        Span::styled(
            text,
            Style::default()
                .fg(status.color())
                .add_modifier(Modifier::BOLD),
        )
    }
}
