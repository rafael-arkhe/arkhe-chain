use async_trait::async_trait;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PreflightRequest {
    pub report: serde_json::Value,
    pub mode: String,
    pub online: bool,
    pub c2pa_a: Option<String>,
    pub c2pa_b: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PreflightEvidence {
    pub result: String,
    pub mode: String,
    pub verifier_version: String,
    pub verifier_sha256: String,
    pub content_hash: String,
    pub envelope_hash: Option<String>,
    pub hard_failures: u32,
    pub checks: Vec<PreflightCheck>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PreflightCheck {
    pub id: String,
    pub passed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPreflight {
    pub evidence: PreflightEvidence,
    pub raw_response: Vec<u8>,
}

#[derive(Debug, Error)]
pub enum PreflightError {
    #[error("preflight transport failure: {0}")]
    Transport(String),
    #[error("preflight returned malformed evidence: {0}")]
    Malformed(String),
    #[error("preflight evidence failed validation: {0}")]
    InvalidEvidence(String),
}

#[cfg_attr(test, mockall::automock)]
#[async_trait]
pub trait PreflightPort: Send + Sync {
    async fn verify(
        &self,
        args: &VerifyProvenanceArgs,
    ) -> anyhow::Result<VerifiedPreflightResponse>;
}

#[derive(Clone)]
pub struct HttpPreflightClient {
    client: Client,
    base_url: String,
}

impl HttpPreflightClient {
    pub fn new(base_url: impl Into<String>) -> Result<Self, PreflightError> {
        let client = Client::builder()
            .build()
            .map_err(|e| PreflightError::Transport(e.to_string()))?;

        Ok(Self {
            client,
            base_url: base_url.into().trim_end_matches('/').to_owned(),
        })
    }
}

#[async_trait]
impl PreflightPort for PreflightClient {
    async fn verify(
        &self,
        args: &VerifyProvenanceArgs,
    ) -> anyhow::Result<VerifiedPreflightResponse> {
        validate_request(args)?;

        let raw_response = response
            .bytes()
            .await
            .map_err(|e| PreflightError::Transport(e.to_string()))?
            .to_vec();

        let evidence: PreflightEvidence = serde_json::from_slice(&raw_response)
            .map_err(|e| PreflightError::Malformed(e.to_string()))?;

        validate_evidence(&request, &evidence)?;

        Ok(VerifiedPreflight {
            evidence,
            raw_response,
        })
    }
}

pub fn validate_evidence(
    request: &PreflightRequest,
    evidence: &PreflightEvidence,
) -> Result<(), PreflightError> {
    if evidence.mode != request.mode {
        return Err(PreflightError::InvalidEvidence("mode mismatch".into()));
    }

    if evidence.result != "PASS" && evidence.result != "FAIL" {
        return Err(PreflightError::InvalidEvidence("unknown result".into()));
    }

    if evidence.checks.is_empty() {
        return Err(PreflightError::InvalidEvidence("empty checks".into()));
    }

    let mut ids = std::collections::HashSet::new();
    for check in &evidence.checks {
        if !ids.insert(check.id.as_str()) {
            return Err(PreflightError::InvalidEvidence(format!(
                "duplicate check id: {}",
                check.id
            )));
        }
    }

    if evidence.result == "PASS" && evidence.hard_failures != 0 {
        return Err(PreflightError::InvalidEvidence(
            "PASS with non-zero hard_failures".into(),
        ));
    }

    if request.mode == "release" && evidence.result == "PASS" && evidence.envelope_hash.is_none() {
        return Err(PreflightError::InvalidEvidence(
            "release PASS without envelope_hash".into(),
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn args(mode: &str) -> VerifyProvenanceArgs {
        VerifyProvenanceArgs {
            tenant_id: "tenant-a".into(),
            idempotency_key: "idem-a".into(),
            report: json!({
                "content_hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "envelope_hash": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "script_sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
            }),
            audio_a: AssetRef {
                url: "https://assets.example/a".into(),
                expected_sha256: "0".repeat(64),
            },
            audio_b: AssetRef {
                url: "https://assets.example/b".into(),
                expected_sha256: "1".repeat(64),
            },
            c2pa_a: if mode == "release" {
                Some(AssetRef {
                    url: "https://assets.example/a".into(),
                    expected_sha256: "0".repeat(64),
                })
            } else {
                None
            },
            c2pa_b: if mode == "release" {
                Some(AssetRef {
                    url: "https://assets.example/b".into(),
                    expected_sha256: "1".repeat(64),
                })
            } else {
                None
            },
            mode: mode.into(),
            online: mode == "release",
        }
    }

    fn pass_evidence(mode: &str) -> PreflightEvidence {
        PreflightEvidence {
            result: "PASS".into(),
            mode: mode.into(),
            verifier_version: "23".into(),
            verifier_sha256: "c".repeat(64),
            content_hash: Some("a".repeat(64)),
            envelope_hash: if mode == "release" {
                Some("b".repeat(64))
            } else {
                None
            },
            release_gate: ReleaseGate {
                applied: mode == "release",
                passed: if mode == "release" { Some(true) } else { None },
                issues: vec![],
            },
            hard_failures: 0,
            checks: vec![CheckEntry {
                id: "I1".into(),
                name: "test".into(),
                result: "PASS".into(),
                severity: "hard".into(),
                detail: String::new(),
            }],
        }
    }

    #[test]
    fn release_pass_requires_some_true() {
        let a = args("release");
        let mut e = pass_evidence("release");
        e.release_gate.passed = None;
        assert!(validate_evidence(&a, &e).is_err());
    }

    #[test]
    fn sanity_rejects_applied_release_gate() {
        let a = args("sanity");
        let mut e = pass_evidence("sanity");
        e.release_gate.applied = true;
        assert!(validate_evidence(&a, &e).is_err());
    }

    #[test]
    fn pass_binds_content_hash() {
        let a = args("sanity");
        let mut e = pass_evidence("sanity");
        e.content_hash = Some("d".repeat(64));
        assert!(validate_evidence(&a, &e).is_err());
    }

    #[test]
    fn pass_binds_verifier_hash() {
        let a = args("sanity");
        let mut e = pass_evidence("sanity");
        e.verifier_sha256 = "d".repeat(64);
        assert!(validate_evidence(&a, &e).is_err());
    }

    #[test]
    fn duplicate_check_ids_are_rejected() {
        let a = args("sanity");
        let mut e = pass_evidence("sanity");
        e.checks.push(e.checks[0].clone());
        assert!(validate_evidence(&a, &e).is_err());
    }
}
