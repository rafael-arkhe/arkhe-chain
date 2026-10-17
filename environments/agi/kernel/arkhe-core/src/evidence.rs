use crate::Digest32;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceEnvelope {
    pub record_hash: Digest32,
    pub kind: String,
    pub subject: Digest32,
    pub payload_digest: Digest32,
    pub policy_digest: Option<Digest32>,
    pub causal_parents: Vec<Digest32>,
}

#[async_trait]
pub trait EvidenceReader: Send + Sync {
    async fn get(&self, record_hash: Digest32) -> Result<Option<EvidenceEnvelope>, String>;
}

#[async_trait]
pub trait EvidenceCommitter: Send + Sync {
    async fn append_verified(&self, evidence: EvidenceEnvelope) -> Result<Digest32, String>;
}

/// A trusted admission boundary calls this only after authorization.
/// Implementations must commit both canonical objects and evidence atomically.
#[async_trait]
pub trait WorkEvidenceCommitter: Send + Sync {
    async fn commit_work(
        &self,
        intent: &crate::work::WorkIntent,
        worker: &crate::worker::WorkerExecutionRecord,
        evidence: EvidenceEnvelope,
    ) -> Result<Digest32, String>;
}
