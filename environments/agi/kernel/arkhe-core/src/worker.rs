use crate::Digest32;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerExecutionRecord {
    pub module_id: String,
    pub module_version: String,
    pub input_digest: Digest32,
    pub output_digest: Digest32,
    pub evidence_refs: Vec<Digest32>,
    pub confidence_bps: Option<u16>,
    pub uncertainty_note: Option<String>,
    pub execution_id: String,
}

impl WorkerExecutionRecord {
    pub fn digest(&self) -> Digest32 {
        crate::CanonicalEncode::object_digest(self)
    }
}
