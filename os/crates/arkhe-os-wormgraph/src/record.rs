use arkhe_os_core::types::ArkheHash;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    pub id: u64,
    pub payload: Vec<u8>,
    pub record_hash: ArkheHash,
}
