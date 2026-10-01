use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextFrame {
    pub provenance: String,
    pub payload: String,
}
