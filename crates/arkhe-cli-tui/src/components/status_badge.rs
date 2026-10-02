use ratatui::style::Style;
use ratatui::text::{Line, Span};

use crate::data::ArkheStatus;
use crate::theme::Palette;

#[derive(Debug, Clone)]
pub struct BadgeContent {
    pub symbol: &'static str,
    pub label: &'static str,
    pub style: Style,
}

pub fn badge_content(status: ArkheStatus) -> BadgeContent {
    let style = match status {
        ArkheStatus::Verified => Style::default().fg(Palette::VERIFIED),
        ArkheStatus::Partial => Style::default().fg(Palette::PARTIAL),
        ArkheStatus::Failed => Style::default().fg(Palette::FAILED),
        ArkheStatus::Nonexistent => Style::default().fg(Palette::DIM),
        ArkheStatus::Pending => Style::default().fg(Palette::PENDING),
        ArkheStatus::Blocked => Style::default().fg(Palette::BLOCKED),
    };
    BadgeContent {
        symbol: status.symbol(),
        label: status.label(),
        style,
    }
}

pub fn render_status_badge(status: ArkheStatus) -> Line<'static> {
    let c = badge_content(status);
    Line::from(vec![
        Span::styled(c.symbol.to_string(), c.style),
        Span::raw(" "),
        Span::styled(c.label.to_string(), c.style),
    ])
}
