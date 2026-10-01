use crate::error::ArkheError;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildConfig {
    pub trust_anchor: String,
    pub disk_budget_bytes: u64,
}

impl BuildConfig {
    pub fn validate(&self) -> Result<(), ArkheError> {
        if self.trust_anchor.is_empty() {
            return Err(ArkheError::ConfigError("Trust anchor empty".into()));
        }
        if self.disk_budget_bytes == 0 {
            return Err(ArkheError::ConfigError("Disk budget is 0".into()));
        }
        Ok(())
    }
}
