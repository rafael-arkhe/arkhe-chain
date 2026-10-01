use ratatui::style::Style;
use ratatui::text::Span;
use crate::theme::ACCENT;

pub struct HashChip;

impl HashChip {
    pub fn truncate(hash: &str) -> String {
        if hash.len() <= 12 {
            hash.to_string()
        } else {
            format!("{}...{}", &hash[..6], &hash[hash.len() - 6..])
        }
    }

    pub fn render_span(hash: &str, expanded: bool) -> Span<'static> {
        let display_hash = if expanded {
            hash.to_string()
        } else {
            Self::truncate(hash)
        };

        Span::styled(display_hash, Style::default().fg(ACCENT))
    }
}
