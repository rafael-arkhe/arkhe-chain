use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootPlan {
    pub modules_to_load: Vec<String>,
}
