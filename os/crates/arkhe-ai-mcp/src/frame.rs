use crate::preamble;
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
pub struct McpFrame {
    pub payload: Vec<u8>,
}

impl McpFrame {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = preamble::MCP_MAGIC.to_vec();
        if let Ok(mut encoded) = postcard::to_allocvec(self) {
            bytes.append(&mut encoded);
        }
        bytes
    }
}
