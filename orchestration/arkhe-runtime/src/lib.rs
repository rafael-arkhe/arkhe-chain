use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope, EvidenceReader},
    review::{HumanReviewEvidence, ReviewDecision},
    work::WorkIntent,
    worker::WorkerExecutionRecord,
    Digest32,
};
use arkhe_governance::{PolicyBinding, PolicyResolver};
use arkhe_kernel::{classify, AuthorizationDecision, Classification, ContainmentGate};

pub mod ap2_role_connector;
#[cfg(feature = "sqlite-dispatch")]
pub mod authenticated_dispatch;
#[cfg(feature = "cognition-full")]
pub mod calibration;
#[cfg(feature = "sqlite-dispatch")]
pub mod capability_broker_daemon;
#[cfg(feature = "cognition-full")]
pub mod cognition_bridge;
pub mod cognitive_advisory;
pub mod control_plane;
#[cfg(feature = "sqlite-activation")]
pub mod governed_executor;
#[cfg(feature = "sqlite-activation")]
pub mod governed_gateway;
pub mod http_error;
pub mod http_routes;
pub mod pg_broker;
pub mod policy;
pub mod portable_wer;
pub mod preview;
pub mod run_report;
pub mod server;
#[cfg(feature = "sqlite-activation")]
pub mod solana_swap_gateway;
#[cfg(feature = "sqlite-activation")]
pub mod solana_swap_upstream;
pub mod task_admission;

pub struct Runtime<R: PolicyResolver> {
    pub gate: ContainmentGate<R>,
}

impl<R: PolicyResolver> Runtime<R> {
    pub fn authorize_proposed_work(
        &self,
        intent: &WorkIntent,
        record: &WorkerExecutionRecord,
        policy: &PolicyBinding,
    ) -> AuthorizationDecision {
        self.gate.authorize(intent, Some(record), policy)
    }

    /// Authorize a protected intent using admitted evidence (and optional review routing).
    /// Always routes through `ContainmentGate::authorize_admitted` or
    /// `ContainmentGate::authorize_routed_admitted` instead of synchronous `authorize`.
    #[allow(clippy::too_many_arguments)]
    pub async fn authorize_protected_work<E: EvidenceReader>(
        &self,
        evidence: &E,
        intent: &WorkIntent,
        record: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        review_decision: Option<&ReviewDecision>,
        human_review: Option<&HumanReviewEvidence>,
        now: i64,
    ) -> AuthorizationDecision {
        match review_decision {
            Some(decision) => {
                self.gate
                    .authorize_routed_admitted(
                        intent,
                        record,
                        policy,
                        evidence,
                        decision,
                        human_review,
                        now,
                    )
                    .await
            }
            None => {
                self.gate
                    .authorize_admitted(intent, record, policy, evidence)
                    .await
            }
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum WorkCommitError {
    #[error("authorization rejected: {0}")]
    Rejected(String),
    #[error("evidence commit failed: {0}")]
    Storage(String),
}

/// Returns a receipt only after the complete evidence transaction has committed.
/// A receipt records authorization; it does not execute external effects.
impl<R: PolicyResolver> Runtime<R> {
    pub async fn commit_proposed_work<S: arkhe_core::evidence::WorkEvidenceCommitter>(
        &self,
        store: &S,
        intent: &WorkIntent,
        record: &WorkerExecutionRecord,
        policy: &PolicyBinding,
    ) -> Result<Digest32, WorkCommitError> {
        if record.input_digest != intent.digest() {
            return Err(WorkCommitError::Rejected(
                "worker record does not bind this WorkIntent".into(),
            ));
        }
        let authorization_ref = match self.gate.authorize(intent, Some(record), policy) {
            AuthorizationDecision::Allow { authorization_ref } => authorization_ref,
            AuthorizationDecision::Reject { reason } => {
                return Err(WorkCommitError::Rejected(reason))
            }
        };
        store
            .commit_work(
                intent,
                record,
                EvidenceEnvelope {
                    record_hash: authorization_ref,
                    kind: "work-authorization".into(),
                    subject: intent.digest(),
                    payload_digest: record.digest(),
                    policy_digest: Some(policy.policy_digest),
                    causal_parents: record.evidence_refs.clone(),
                },
            )
            .await
            .map_err(WorkCommitError::Storage)
    }

    /// Authorize and commit a protected intent via `authorize_admitted` or
    /// `authorize_routed_admitted`, persisting the authorization envelope after
    /// verifying admitted analysis and optional human review evidence.
    #[allow(clippy::too_many_arguments)]
    pub async fn commit_admitted_work<S: EvidenceReader + EvidenceCommitter>(
        &self,
        store: &S,
        intent: &WorkIntent,
        record: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        review_decision: Option<&ReviewDecision>,
        human_review: Option<&HumanReviewEvidence>,
        now: i64,
    ) -> Result<Digest32, WorkCommitError> {
        if classify(&intent.intent_type) != Classification::Protected {
            return Err(WorkCommitError::Rejected(
                "admitted authorization path is for protected intents".into(),
            ));
        }
        let authorization_ref = match self
            .authorize_protected_work(
                store,
                intent,
                record,
                policy,
                review_decision,
                human_review,
                now,
            )
            .await
        {
            AuthorizationDecision::Allow { authorization_ref } => authorization_ref,
            AuthorizationDecision::Reject { reason } => {
                return Err(WorkCommitError::Rejected(reason));
            }
        };
        let mut causal_parents = vec![record.digest()];
        if let Some(human) = human_review {
            let h = human.attestation.digest();
            if !causal_parents.contains(&h) {
                causal_parents.push(h);
            }
        }
        store
            .append_verified(EvidenceEnvelope {
                record_hash: authorization_ref,
                kind: "work-authorization".into(),
                subject: intent.digest(),
                payload_digest: record.digest(),
                policy_digest: Some(policy.policy_digest),
                causal_parents,
            })
            .await
            .map_err(WorkCommitError::Storage)
    }
}
