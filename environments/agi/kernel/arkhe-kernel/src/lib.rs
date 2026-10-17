use arkhe_core::{
    work::{WorkIntent, WorkIntentType},
    worker::WorkerExecutionRecord,
    Digest32,
};
use arkhe_governance::{PolicyBinding, PolicyResolver, PolicyVerdict};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Classification {
    Protected,
    Unprotected,
}

pub fn classify(t: &WorkIntentType) -> Classification {
    use WorkIntentType::*;
    match t {
        DraftDocument | QueryKnowledgeBase | Simulate => Classification::Unprotected,
        _ => Classification::Protected,
    }
}

#[derive(Debug, Clone)]
pub enum AuthorizationDecision {
    Allow { authorization_ref: Digest32 },
    Reject { reason: String },
}

pub struct ContainmentGate<R: PolicyResolver> {
    resolver: R,
    emergency_stop: bool,
}

impl<R: PolicyResolver> ContainmentGate<R> {
    pub fn new(resolver: R) -> Self {
        Self {
            resolver,
            emergency_stop: false,
        }
    }

    pub fn set_emergency_stop(&mut self, enabled: bool) {
        self.emergency_stop = enabled;
    }

    pub fn authorize(
        &self,
        intent: &WorkIntent,
        worker_record: Option<&WorkerExecutionRecord>,
        policy: &PolicyBinding,
    ) -> AuthorizationDecision {
        if self.emergency_stop {
            return AuthorizationDecision::Reject {
                reason: "emergency stop".into(),
            };
        }

        if classify(&intent.intent_type) == Classification::Protected && worker_record.is_none() {
            return AuthorizationDecision::Reject {
                reason: "protected intent missing WorkerExecutionRecord".into(),
            };
        }

        match self.resolver.resolve(intent, policy) {
            PolicyVerdict::Allow => {
                let mut bytes = intent.digest().0.to_vec();
                bytes.extend_from_slice(&policy.policy_digest.0);
                if let Some(w) = worker_record {
                    bytes.extend_from_slice(&w.digest().0);
                }
                AuthorizationDecision::Allow {
                    authorization_ref: Digest32::blake3(b"AKG:AUTHZ:v0-REF\0", &bytes),
                }
            }
            PolicyVerdict::Deny(r) | PolicyVerdict::Inconclusive(r) => {
                AuthorizationDecision::Reject { reason: r }
            }
        }
    }
}
