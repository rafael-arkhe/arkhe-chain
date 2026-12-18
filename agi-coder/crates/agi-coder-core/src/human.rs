//! Human boundary contracts (`arkhe-human`).
//!
//! By construction, Arkhe verifies every machine module inside the perimeter and
//! models the human/institutional operator as an unverified ImputationPoint.

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RiskTier {
    Low = 0,
    Medium = 1,
    High = 2,
    Critical = 3,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum HumanBoundaryError {
    #[error("operator_id_hash cannot be empty")]
    EmptyOperatorHash,
    #[error("imputation operator hash mismatch against consent scope")]
    OperatorMismatch,
    #[error("action '{action}' at risk tier {tier:?} exceeds operator ConsentScope")]
    ScopeExceeded { action: String, tier: RiskTier },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentScope {
    pub operator_id_hash: String,
    pub granted_actions: Vec<String>,
    pub max_risk_tier: RiskTier,
    pub jurisdiction: String,
}

impl ConsentScope {
    pub fn allows(&self, action: &str, tier: RiskTier) -> bool {
        if self.operator_id_hash.trim().is_empty() || tier > self.max_risk_tier {
            return false;
        }
        self.granted_actions
            .iter()
            .any(|allowed| allowed == "*" || allowed == action)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImputationPoint {
    pub operator_id_hash: String,
    pub jurisdiction: String,
    pub role: String,
    pub mandate_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImputationRecord {
    pub action_id: String,
    pub proposal_hash: String,
    pub operator_id_hash: String,
    pub jurisdiction: String,
    pub rationale: String,
    pub record_digest: String,
}

/// Outer accountability boundary; intentionally exposes no human verification API.
pub trait HumanBoundary {
    fn imputation_point(&self) -> &ImputationPoint;
    fn consent_scope(&self) -> &ConsentScope;

    /// Always returns `false`: the human operator sits outside machine verification.
    fn is_verified_entity(&self) -> bool {
        false
    }
}

#[derive(Debug, Clone)]
pub struct HumanOperatorBoundary {
    imputation: ImputationPoint,
    scope: ConsentScope,
    records: Vec<ImputationRecord>,
}

impl HumanOperatorBoundary {
    pub fn new(
        imputation: ImputationPoint,
        scope: ConsentScope,
    ) -> Result<Self, HumanBoundaryError> {
        if imputation.operator_id_hash.trim().is_empty() {
            return Err(HumanBoundaryError::EmptyOperatorHash);
        }
        if imputation.operator_id_hash != scope.operator_id_hash {
            return Err(HumanBoundaryError::OperatorMismatch);
        }
        Ok(Self {
            imputation,
            scope,
            records: Vec::new(),
        })
    }

    pub fn attribute(
        &mut self,
        action_id: &str,
        proposal_hash: &str,
        action_type: &str,
        risk_tier: RiskTier,
        rationale: &str,
    ) -> Result<ImputationRecord, HumanBoundaryError> {
        if !self.scope.allows(action_type, risk_tier) {
            return Err(HumanBoundaryError::ScopeExceeded {
                action: action_type.to_string(),
                tier: risk_tier,
            });
        }
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ARKHE:HUMAN:IMPUTATION:v1:");
        hasher.update(action_id.as_bytes());
        hasher.update(proposal_hash.as_bytes());
        hasher.update(self.imputation.operator_id_hash.as_bytes());
        hasher.update(self.imputation.jurisdiction.as_bytes());
        hasher.update(rationale.as_bytes());
        let record_digest = hasher.finalize().to_hex().to_string();

        let rec = ImputationRecord {
            action_id: action_id.to_string(),
            proposal_hash: proposal_hash.to_string(),
            operator_id_hash: self.imputation.operator_id_hash.clone(),
            jurisdiction: self.imputation.jurisdiction.clone(),
            rationale: rationale.to_string(),
            record_digest,
        };
        self.records.push(rec.clone());
        Ok(rec)
    }

    pub fn records(&self) -> &[ImputationRecord] {
        &self.records
    }
}

impl HumanBoundary for HumanOperatorBoundary {
    fn imputation_point(&self) -> &ImputationPoint {
        &self.imputation
    }

    fn consent_scope(&self) -> &ConsentScope {
        &self.scope
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_consent_scope_and_non_verified_invariant() {
        let mut boundary = HumanOperatorBoundary::new(
            ImputationPoint {
                operator_id_hash: "op-hash-br-01".into(),
                jurisdiction: "BR".into(),
                role: "sovereign-operator".into(),
                mandate_id: "mandate-2026".into(),
            },
            ConsentScope {
                operator_id_hash: "op-hash-br-01".into(),
                granted_actions: vec!["REPLY".into(), "PLAN".into()],
                max_risk_tier: RiskTier::High,
                jurisdiction: "BR".into(),
            },
        )
        .unwrap();

        assert!(!boundary.is_verified_entity());

        let rec = boundary
            .attribute(
                "act-1",
                "prop-hash-1",
                "REPLY",
                RiskTier::Medium,
                "approved within scope",
            )
            .unwrap();
        assert_eq!(rec.operator_id_hash, "op-hash-br-01");

        let denied = boundary.attribute(
            "act-2",
            "prop-hash-2",
            "TOOL_CALL",
            RiskTier::High,
            "blocked",
        );
        assert!(matches!(
            denied,
            Err(HumanBoundaryError::ScopeExceeded { .. })
        ));

        let denied_tier = boundary.attribute(
            "act-3",
            "prop-hash-3",
            "REPLY",
            RiskTier::Critical,
            "blocked",
        );
        assert!(matches!(
            denied_tier,
            Err(HumanBoundaryError::ScopeExceeded { .. })
        ));
    }
}
