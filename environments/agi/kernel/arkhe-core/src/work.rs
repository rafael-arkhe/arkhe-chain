use crate::Digest32;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum WorkIntentType {
    Publish,
    ApproveExpense,
    Hire,
    Fire,
    SignContract,
    ReleaseSoftware,
    DraftDocument,
    QueryKnowledgeBase,
    Simulate,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkIntent {
    pub requested_by: String,
    pub intent_type: WorkIntentType,
    pub target: Digest32,
    pub parameters_digest: Digest32,
    pub context_refs: Vec<Digest32>,
    pub request_identity: Digest32,
    pub claimed_created_at: i64,
}

impl WorkIntent {
    pub fn digest(&self) -> Digest32 {
        crate::CanonicalEncode::object_digest(self)
    }

    pub fn operation_id(&self) -> Digest32 {
        let tuple = (&self.intent_type, self.target, self.request_identity);
        let bytes = serde_json::to_vec(&tuple).expect("serializable");
        Digest32::blake3(b"AKG:OPERATION:v0-REF\0", &bytes)
    }
}
