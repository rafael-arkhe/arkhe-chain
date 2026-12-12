#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashMode {
    Truncated,
    Full,
}

#[derive(Debug, Clone)]
pub struct HashChip {
    pub full_hex: String,
    pub mode: HashMode,
    pub front: usize,
    pub back: usize,
}

impl HashChip {
    pub fn truncated(full_hex: impl Into<String>) -> Self {
        Self {
            full_hex: full_hex.into(),
            mode: HashMode::Truncated,
            front: 8,
            back: 8,
        }
    }

    pub fn full(full_hex: impl Into<String>) -> Self {
        Self {
            full_hex: full_hex.into(),
            mode: HashMode::Full,
            front: 0,
            back: 0,
        }
    }

    pub fn render(&self) -> String {
        match self.mode {
            HashMode::Full => self.full_hex.clone(),
            HashMode::Truncated => {
                let len = self.full_hex.len();
                let cutoff = self.front + self.back + 1;
                if len <= cutoff {
                    self.full_hex.clone()
                } else {
                    format!(
                        "{}\u{2026}{}",
                        &self.full_hex[..self.front],
                        &self.full_hex[len - self.back..]
                    )
                }
            }
        }
    }

    pub fn is_truncated(&self) -> bool {
        self.render().contains('\u{2026}')
    }
}
