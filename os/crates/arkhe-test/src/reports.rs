//! Relatórios de teste assinados e content-addressed (I-T07).

use crate::harness::falsifier::FalsifierResult;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestReportEnvelope {
    pub suite_name: String,
    pub commit_hash: String,
    pub results: Vec<FalsifierResult>,
    pub all_passed: bool,
    pub cid: String,
    pub content_hash: [u8; 32],
}

impl TestReportEnvelope {
    pub fn build(
        suite_name: impl Into<String>,
        commit_hash: impl Into<String>,
        results: Vec<FalsifierResult>,
    ) -> Self {
        let all_passed = results.iter().all(|r| r.passed);
        let suite_name = suite_name.into();
        let commit_hash = commit_hash.into();

        let mut hasher = blake3::Hasher::new_derive_key("arkhe-test-report-v1");
        hasher.update(suite_name.as_bytes());
        hasher.update(commit_hash.as_bytes());
        for r in &results {
            hasher.update(r.invariant.as_str().as_bytes());
            hasher.update(&[u8::from(r.passed)]);
            hasher.update(&[u8::from(r.valid_passed)]);
            hasher.update(&[u8::from(r.falsifier_rejected)]);
            hasher.update(r.details.as_bytes());
        }
        let content_hash = *hasher.finalize().as_bytes();
        let cid = format!("bafk{}", hex::encode(content_hash));

        Self {
            suite_name,
            commit_hash,
            results,
            all_passed,
            cid,
            content_hash,
        }
    }
}
