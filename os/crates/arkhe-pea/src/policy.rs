use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyEngine {
    pub active_hotfixes: Vec<String>,
}

impl Default for PolicyEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl PolicyEngine {
    pub fn new() -> Self {
        Self {
            active_hotfixes: Vec::new(),
        }
    }

    pub fn apply_hotfix(&mut self, id: impl Into<String>) {
        self.active_hotfixes.push(id.into());
    }
}
