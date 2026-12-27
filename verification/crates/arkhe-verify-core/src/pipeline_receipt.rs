//! Offline deterministic verifier for the canonical 5-layer AGI runtime
//! `EvidenceEnvelope` causal chain (`arkhe-runtime` -> `PgWormGraph`).
//!
//! Pure, I/O-free verification: never accesses the clock, network, or
//! filesystem, and never grants kernel transition authority.

use arkhe_core::{evidence::EvidenceEnvelope, Digest32};
use serde::{Deserialize, Serialize};

/// Canonical envelope kind emitted by the cognitive proposal layer.
pub const KIND_COGNITIVE_PROPOSAL: &str = "cognitive-proposal";
/// Canonical envelope kind emitted by the Lean 4 formal verification layer.
pub const KIND_FORMAL_VERDICT: &str = "formal-verdict";
/// Canonical envelope kind emitted by the containment authorization layer.
pub const KIND_WORK_AUTHORIZATION: &str = "work-authorization";
/// Canonical envelope kind emitted by the host execution dispatch layer.
pub const KIND_EXECUTION_RECEIPT: &str = "execution-receipt";

/// Domain-separated hash prefix for canonical Lean 4 formal verdict envelopes.
pub const FORMAL_VERDICT_ENVELOPE_DOMAIN: &[u8] = b"AKG:FORMAL:LEAN4:VERDICT:v1\0";
/// Domain-separated hash prefix for canonical execution receipt envelopes.
pub const EXECUTION_RECEIPT_ENVELOPE_DOMAIN: &[u8] = b"AKG:RUNTIME:RECEIPT:v1\0";

/// Bundle of causally linked envelopes persisted during a governed AGI run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgiPipelineReceiptBundle {
    pub intent_digest: Digest32,
    pub policy_digest: Digest32,
    pub formal_verdict_code: String,
    pub cognitive_proposal: EvidenceEnvelope,
    pub formal_verdict: EvidenceEnvelope,
    pub work_authorization: EvidenceEnvelope,
    pub execution_receipt: EvidenceEnvelope,
}

/// Deterministic verification report returned by [`verify_agi_pipeline_receipt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedAgiPipelineReceipt {
    pub intent_digest: Digest32,
    pub policy_digest: Digest32,
    pub cognitive_proposal_hash: Digest32,
    pub formal_verdict_hash: Digest32,
    pub authorization_hash: Digest32,
    pub execution_receipt_hash: Digest32,
}

/// Verifies the causal integrity and constitutional invariants of a 5-layer
/// AGI pipeline receipt bundle offline.
pub fn verify_agi_pipeline_receipt(
    bundle: &AgiPipelineReceiptBundle,
) -> Result<VerifiedAgiPipelineReceipt, String> {
    if bundle.intent_digest == Digest32::ZERO {
        return Err("intent_digest must be non-zero".into());
    }
    if bundle.formal_verdict_code != "OK" {
        return Err(format!(
            "formal verdict must be OK, got {}",
            bundle.formal_verdict_code
        ));
    }

    let c = &bundle.cognitive_proposal;
    let f = &bundle.formal_verdict;
    let a = &bundle.work_authorization;
    let e = &bundle.execution_receipt;

    if c.kind != KIND_COGNITIVE_PROPOSAL {
        return Err(format!(
            "expected {KIND_COGNITIVE_PROPOSAL}, got {}",
            c.kind
        ));
    }
    if f.kind != KIND_FORMAL_VERDICT {
        return Err(format!("expected {KIND_FORMAL_VERDICT}, got {}", f.kind));
    }
    if a.kind != KIND_WORK_AUTHORIZATION {
        return Err(format!(
            "expected {KIND_WORK_AUTHORIZATION}, got {}",
            a.kind
        ));
    }
    if e.kind != KIND_EXECUTION_RECEIPT {
        return Err(format!("expected {KIND_EXECUTION_RECEIPT}, got {}", e.kind));
    }

    for (label, env) in [
        ("cognitive_proposal", c),
        ("formal_verdict", f),
        ("work_authorization", a),
        ("execution_receipt", e),
    ] {
        if env.record_hash == Digest32::ZERO {
            return Err(format!("{label} has zero record_hash"));
        }
        if env.subject != bundle.intent_digest {
            return Err(format!("{label} subject does not match intent_digest"));
        }
        if env.policy_digest != Some(bundle.policy_digest) {
            return Err(format!(
                "{label} policy_digest does not match bundle policy"
            ));
        }
    }

    if !f.causal_parents.contains(&c.record_hash) {
        return Err("formal_verdict does not causally link to cognitive_proposal".into());
    }
    if !a.causal_parents.contains(&f.record_hash) {
        return Err("work_authorization does not causally link to formal_verdict".into());
    }
    if !e.causal_parents.contains(&a.record_hash) {
        return Err("execution_receipt does not causally link to work_authorization".into());
    }

    Ok(VerifiedAgiPipelineReceipt {
        intent_digest: bundle.intent_digest,
        policy_digest: bundle.policy_digest,
        cognitive_proposal_hash: c.record_hash,
        formal_verdict_hash: f.record_hash,
        authorization_hash: a.record_hash,
        execution_receipt_hash: e.record_hash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_bundle() -> AgiPipelineReceiptBundle {
        let intent = Digest32::blake3(b"test-intent", b"1");
        let policy = Digest32::blake3(b"test-policy", b"1");
        let c_hash = Digest32::blake3(b"test-cog", b"1");
        let f_hash = Digest32::blake3(FORMAL_VERDICT_ENVELOPE_DOMAIN, b"ok");
        let a_hash = Digest32::blake3(b"test-authz", b"1");
        let e_hash = Digest32::blake3(EXECUTION_RECEIPT_ENVELOPE_DOMAIN, b"receipt");

        AgiPipelineReceiptBundle {
            intent_digest: intent,
            policy_digest: policy,
            formal_verdict_code: "OK".into(),
            cognitive_proposal: EvidenceEnvelope {
                record_hash: c_hash,
                kind: KIND_COGNITIVE_PROPOSAL.into(),
                subject: intent,
                payload_digest: c_hash,
                policy_digest: Some(policy),
                causal_parents: vec![],
            },
            formal_verdict: EvidenceEnvelope {
                record_hash: f_hash,
                kind: KIND_FORMAL_VERDICT.into(),
                subject: intent,
                payload_digest: f_hash,
                policy_digest: Some(policy),
                causal_parents: vec![c_hash],
            },
            work_authorization: EvidenceEnvelope {
                record_hash: a_hash,
                kind: KIND_WORK_AUTHORIZATION.into(),
                subject: intent,
                payload_digest: c_hash,
                policy_digest: Some(policy),
                causal_parents: vec![f_hash],
            },
            execution_receipt: EvidenceEnvelope {
                record_hash: e_hash,
                kind: KIND_EXECUTION_RECEIPT.into(),
                subject: intent,
                payload_digest: e_hash,
                policy_digest: Some(policy),
                causal_parents: vec![a_hash],
            },
        }
    }

    #[test]
    fn verifies_valid_five_layer_causal_chain() {
        let bundle = sample_bundle();
        let verified = verify_agi_pipeline_receipt(&bundle).expect("valid chain");
        assert_eq!(verified.intent_digest, bundle.intent_digest);
        assert_eq!(
            verified.execution_receipt_hash,
            bundle.execution_receipt.record_hash
        );
    }

    #[test]
    fn rejects_non_ok_formal_verdict_or_broken_parent_link() {
        let mut bad_verdict = sample_bundle();
        bad_verdict.formal_verdict_code = "ERR_SAFETY_LOW".into();
        assert!(verify_agi_pipeline_receipt(&bad_verdict).is_err());

        let mut broken_chain = sample_bundle();
        broken_chain.execution_receipt.causal_parents.clear();
        assert!(verify_agi_pipeline_receipt(&broken_chain).is_err());
    }

    #[test]
    fn pipeline_receipt_structs_reject_unknown_fields_fail_closed() {
        let bundle = sample_bundle();
        let verified = verify_agi_pipeline_receipt(&bundle).expect("valid chain");

        let mut bundle_json = serde_json::to_value(&bundle).expect("serializar bundle");
        bundle_json.as_object_mut().expect("objeto JSON").insert(
            "campo_desconhecido_f01".to_string(),
            serde_json::json!(true),
        );
        let bundle_err = serde_json::from_value::<AgiPipelineReceiptBundle>(bundle_json)
            .expect_err("FAIL_CLOSED: AgiPipelineReceiptBundle aceitou campo desconhecido");
        assert!(bundle_err.to_string().contains("unknown field"));

        let mut verified_json = serde_json::to_value(&verified).expect("serializar verified");
        verified_json.as_object_mut().expect("objeto JSON").insert(
            "campo_desconhecido_f01".to_string(),
            serde_json::json!(true),
        );
        let verified_err = serde_json::from_value::<VerifiedAgiPipelineReceipt>(verified_json)
            .expect_err("FAIL_CLOSED: VerifiedAgiPipelineReceipt aceitou campo desconhecido");
        assert!(verified_err.to_string().contains("unknown field"));
    }
}
