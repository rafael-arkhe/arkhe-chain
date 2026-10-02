use ratatui::style::{Color, Modifier, Style};

#[derive(Debug, Clone, Copy)]
pub struct Palette;

impl Palette {
    pub const BG: Color = Color::Rgb(10, 10, 26);
    pub const SURFACE: Color = Color::Rgb(13, 17, 23);
    pub const BORDER: Color = Color::Rgb(28, 33, 40);
    pub const BORDER_HI: Color = Color::Rgb(48, 54, 61);
    pub const FG: Color = Color::Rgb(230, 237, 243);
    pub const MUTED: Color = Color::Rgb(139, 148, 158);
    pub const DIM: Color = Color::Rgb(72, 79, 88);
    pub const VERIFIED: Color = Color::Rgb(63, 185, 80);
    pub const PARTIAL: Color = Color::Rgb(210, 153, 34);
    pub const FAILED: Color = Color::Rgb(248, 81, 73);
    pub const PENDING: Color = Color::Rgb(88, 166, 255);
    pub const BLOCKED: Color = Color::Rgb(163, 113, 247);
    pub const ACCENT: Color = Color::Rgb(121, 192, 255);

    pub fn base() -> Style {
        Style::default().fg(Self::FG).bg(Self::BG)
    }

    pub fn surface() -> Style {
        Style::default().fg(Self::FG).bg(Self::SURFACE)
    }

    pub fn muted() -> Style {
        Style::default().fg(Self::MUTED).bg(Self::BG)
    }

    pub fn dim() -> Style {
        Style::default().fg(Self::DIM).bg(Self::BG)
    }

    pub fn border() -> Style {
        Style::default().fg(Self::BORDER).bg(Self::BG)
    }

    pub fn border_hi() -> Style {
        Style::default().fg(Self::BORDER_HI).bg(Self::BG)
    }

    pub fn accent() -> Style {
        Style::default().fg(Self::ACCENT).bg(Self::BG)
    }

    pub fn selected() -> Style {
        Style::default()
            .fg(Self::FG)
            .bg(Self::SURFACE)
            .add_modifier(Modifier::BOLD)
    }
}
