//! Re-export canônico do contrato puro e determinístico `arkhe.belief-state.v1`
//! definido em `arkhe-core` para leitura e verificação offline de
//! `BeliefStateSnapshot` (`M1` -> `M2`, `INT-03`).
//!
//! Mantém fonte única de verdade em `arkhe-core::belief_state` (zero tipos
//! duplicados) e é 100% compatível com a invariante `pure_verifier` de
//! `arkhe-verify-core`.

pub use arkhe_core::belief_state::*;

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_core::Digest32;

    #[test]
    fn canonical_snapshot_roundtrip_and_tamper_rejection() {
        let mut snap = BeliefStateSnapshot {
            schema_version: BELIEF_STATE_SCHEMA_VERSION.to_string(),
            revision_epoch: 1,
            records: vec![BeliefRecord {
                belief_id: "fact-verify-core".to_string(),
                kind: BeliefKind::VerifiedFact,
                content_digest: "a".repeat(64),
                provenance_refs: vec!["b".repeat(64)],
                epistemic_uncertainty_bps: 100,
                aleatoric_uncertainty_bps: 50,
                supersedes_belief_id: None,
                tombstone_ref: None,
                revision_epoch: 1,
            }],
            conflicts: vec![],
            mmr_root: Some("c".repeat(64)),
            snapshot_digest: String::new(),
        };
        snap.snapshot_digest = snap.compute_snapshot_digest().expect("compute digest");

        let json = snap.to_canonical_json().expect("canonical json");
        let verified = verify_belief_state_snapshot_json(&json).expect("verify snapshot");
        assert_eq!(verified, snap);
        assert!(verified.is_admissible_fact_premise("fact-verify-core"));
        assert_ne!(verified.snapshot_digest_32(), Digest32::ZERO);

        let tampered = json.replace("fact-verify-core", "fact-tampered");
        assert!(verify_belief_state_snapshot_json(&tampered).is_err());
    }
}
