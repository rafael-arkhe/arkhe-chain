use arkhe_os_core::types::ArkheHash;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StageReceipt {
    pub stage_id: u8,
    pub record_hash: ArkheHash,
}
