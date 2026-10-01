pub struct AIResourceBudget {
    pub max_tokens: u32,
}

impl AIResourceBudget {
    pub fn default_budget() -> Self {
        Self { max_tokens: 4096 }
    }
}
