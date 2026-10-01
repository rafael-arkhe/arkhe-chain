use ratatui::style::Color;

pub const BG: Color = Color::Rgb(0x0a, 0x0a, 0x1a);
pub const SURFACE: Color = Color::Rgb(0x0d, 0x11, 0x17);
pub const BORDER: Color = Color::Rgb(0x1c, 0x21, 0x28);
pub const BORDER_HI: Color = Color::Rgb(0x30, 0x36, 0x3d);
pub const FG: Color = Color::Rgb(0xe6, 0xed, 0xf3);
pub const MUTED: Color = Color::Rgb(0x8b, 0x94, 0x9e);
pub const DIM: Color = Color::Rgb(0x48, 0x4f, 0x58);

pub const VERIFIED: Color = Color::Rgb(0x3f, 0xb9, 0x50);
pub const PARTIAL: Color = Color::Rgb(0xd2, 0x99, 0x22);
pub const FAILED: Color = Color::Rgb(0xf8, 0x51, 0x49);
pub const PENDING: Color = Color::Rgb(0x58, 0xa6, 0xff);
pub const BLOCKED: Color = Color::Rgb(0x8a, 0x63, 0xd2);
pub const ACCENT: Color = Color::Rgb(0x79, 0xc0, 0xff);

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ArkheStatus {
    Verified,
    Partial,
    Failed,
    Nonexistent,
    Pending,
    Blocked,
}

impl ArkheStatus {
    pub fn symbol(&self) -> &'static str {
        match self {
            ArkheStatus::Verified => "✓",
            ArkheStatus::Partial => "⚠",
            ArkheStatus::Failed => "✗",
            ArkheStatus::Nonexistent => "○",
            ArkheStatus::Pending => "◐",
            ArkheStatus::Blocked => "🔒",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            ArkheStatus::Verified => "VERIFIED",
            ArkheStatus::Partial => "PARTIAL",
            ArkheStatus::Failed => "FAILED",
            ArkheStatus::Nonexistent => "NONEXISTENT",
            ArkheStatus::Pending => "PENDING",
            ArkheStatus::Blocked => "BLOCKED",
        }
    }

    pub fn color(&self) -> Color {
        match self {
            ArkheStatus::Verified => VERIFIED,
            ArkheStatus::Partial => PARTIAL,
            ArkheStatus::Failed => FAILED,
            ArkheStatus::Nonexistent => DIM,
            ArkheStatus::Pending => PENDING,
            ArkheStatus::Blocked => BLOCKED,
        }
    }
}
