//! Verificação fail-closed de quórum Ed25519 e vínculo causal para `Lean4RefinementProof`.
use arkhe_core::{
    formal_proof::{Lean4RefinementPolicy, Lean4RefinementProof},
    work::WorkIntent,
    worker::WorkerExecutionRecord,
    Digest32,
};
use ed25519_dalek::{Signature, VerifyingKey};
use std::collections::HashSet;

const REQUIRED_KERNEL_MODE: &str = "lean4-ffi";
const MAX_QUORUM_VERIFIERS: usize = 64;

/// Verifica criptograficamente o quórum Ed25519 e o vínculo causal de [`Lean4RefinementProof`]
/// com a política, o [`WorkIntent`] e o [`WorkerExecutionRecord`].
pub fn verify(
    proof: &Lean4RefinementProof,
    spec: &Lean4RefinementPolicy,
    policy: Digest32,
    intent: &WorkIntent,
    worker: &WorkerExecutionRecord,
) -> Result<(), &'static str> {
    if policy == Digest32::ZERO {
        return Err("Lean 4 refinement policy digest cannot be zero");
    }
    if proof.policy_digest != policy || spec.policy_digest != policy {
        return Err("Lean 4 refinement policy digest mismatch");
    }
    if proof.kernel_mode != REQUIRED_KERNEL_MODE
        || spec.required_kernel_mode != REQUIRED_KERNEL_MODE
    {
        return Err("Lean 4 refinement requires lean4-ffi kernel_mode");
    }
    if !proof.approved || proof.verdict_code != 0 {
        return Err("Lean 4 refinement verdict rejected");
    }
    if proof.intent_digest != intent.digest() {
        return Err("Lean 4 refinement intent digest mismatch");
    }
    if proof.proposal_digest != worker.digest() {
        return Err("Lean 4 refinement proposal digest mismatch");
    }
    if proof.verdict_digest == Digest32::ZERO || proof.commit_certificate_digest == Digest32::ZERO {
        return Err("Lean 4 refinement proof digests cannot be zero");
    }

    let threshold = spec.quorum_threshold as usize;
    let total = spec.total_verifiers as usize;
    if threshold == 0
        || spec.trusted_verifiers.is_empty()
        || spec.trusted_verifiers.len() > MAX_QUORUM_VERIFIERS
        || threshold > spec.trusted_verifiers.len()
        || spec.trusted_verifiers.len() > total
    {
        return Err("invalid Lean 4 refinement quorum policy");
    }

    let mut seen_keys = HashSet::with_capacity(spec.trusted_verifiers.len());
    for (verifier_id, key_bytes) in &spec.trusted_verifiers {
        if verifier_id.trim().is_empty() || !seen_keys.insert(*key_bytes) {
            return Err("invalid Lean 4 refinement trusted verifiers");
        }
        let verifying_key = VerifyingKey::from_bytes(key_bytes)
            .map_err(|_| "invalid Lean 4 refinement trusted verifier key")?;
        if verifying_key.is_weak() {
            return Err("weak Lean 4 refinement trusted verifier key");
        }
    }

    if proof.quorum_signatures.is_empty() || proof.quorum_signatures.len() > MAX_QUORUM_VERIFIERS {
        return Err("missing or unbounded Lean 4 refinement quorum signatures");
    }

    let signing_digest = proof.signing_digest();
    let mut accepted_ids = HashSet::with_capacity(proof.quorum_signatures.len());
    for entry in &proof.quorum_signatures {
        let Some(key_bytes) = spec.trusted_verifiers.get(&entry.verifier_id) else {
            return Err("untrusted Lean 4 refinement verifier signature");
        };
        if !accepted_ids.insert(entry.verifier_id.as_str()) {
            return Err("duplicate Lean 4 refinement verifier signature");
        }
        let verifying_key = VerifyingKey::from_bytes(key_bytes)
            .map_err(|_| "invalid Lean 4 refinement trusted verifier key")?;
        let signature = Signature::from_slice(&entry.signature)
            .map_err(|_| "invalid Lean 4 refinement verifier signature")?;
        verifying_key
            .verify_strict(&signing_digest.0, &signature)
            .map_err(|_| "invalid Lean 4 refinement verifier signature")?;
    }

    if accepted_ids.len() < threshold {
        return Err("Lean 4 refinement quorum threshold not met");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_core::{
        formal_proof::Lean4VerifierSignature,
        work::{RequestIdentity, WorkIntentType},
        worker::CognitiveOperation,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use std::collections::BTreeMap;

    fn sample_fixture() -> (
        Lean4RefinementProof,
        Lean4RefinementPolicy,
        Digest32,
        WorkIntent,
        WorkerExecutionRecord,
        [SigningKey; 3],
    ) {
        let keys = [
            SigningKey::from_bytes(&[11u8; 32]),
            SigningKey::from_bytes(&[12u8; 32]),
            SigningKey::from_bytes(&[13u8; 32]),
        ];
        let policy = Digest32([7u8; 32]);
        let worker = WorkerExecutionRecord {
            classification: None,
            operation: Some(CognitiveOperation::Analyze),
            module_id: "lean4-prover".into(),
            module_version: "1".into(),
            input_digest: Digest32([2u8; 32]),
            output_digest: Digest32([3u8; 32]),
            evidence_refs: vec![],
            confidence_bps: None,
            uncertainty_note: None,
            execution_id: "lean4-exec-1".into(),
            formal_invariant_proof: None,
        };
        let intent = WorkIntent {
            requested_by: "operator".into(),
            intent_type: WorkIntentType::Publish,
            target: Digest32([4u8; 32]),
            parameters_digest: worker.output_digest,
            context: vec![],
            context_refs: vec![],
            request_identity: RequestIdentity::new(b"lean4-req-1"),
            claimed_created_at: 0,
        };
        let trusted_verifiers = BTreeMap::from([
            ("verifier-1".into(), keys[0].verifying_key().to_bytes()),
            ("verifier-2".into(), keys[1].verifying_key().to_bytes()),
            ("verifier-3".into(), keys[2].verifying_key().to_bytes()),
        ]);
        let spec = Lean4RefinementPolicy {
            required_kernel_mode: REQUIRED_KERNEL_MODE.into(),
            quorum_threshold: 2,
            total_verifiers: 3,
            policy_digest: policy,
            trusted_verifiers,
        };
        let mut proof = Lean4RefinementProof {
            intent_digest: intent.digest(),
            proposal_digest: worker.digest(),
            verdict_digest: Digest32([8u8; 32]),
            commit_certificate_digest: Digest32([9u8; 32]),
            policy_digest: policy,
            kernel_mode: REQUIRED_KERNEL_MODE.into(),
            verdict_code: 0,
            approved: true,
            commit_lamport: 42,
            quorum_signatures: vec![],
        };
        let signing_digest = proof.signing_digest();
        proof.quorum_signatures = vec![
            Lean4VerifierSignature {
                verifier_id: "verifier-1".into(),
                signature: keys[0].sign(&signing_digest.0).to_bytes().to_vec(),
            },
            Lean4VerifierSignature {
                verifier_id: "verifier-2".into(),
                signature: keys[1].sign(&signing_digest.0).to_bytes().to_vec(),
            },
        ];
        (proof, spec, policy, intent, worker, keys)
    }

    #[test]
    fn accepts_valid_two_of_three_quorum() {
        let (proof, spec, policy, intent, worker, _) = sample_fixture();
        assert!(verify(&proof, &spec, policy, &intent, &worker).is_ok());
    }

    #[test]
    fn rejects_zero_digests_and_invalid_policy_bounds() {
        let (proof, spec, policy, intent, worker, keys) = sample_fixture();

        assert!(verify(&proof, &spec, Digest32::ZERO, &intent, &worker).is_err());

        let mut zero_verdict = proof.clone();
        zero_verdict.verdict_digest = Digest32::ZERO;
        assert!(verify(&zero_verdict, &spec, policy, &intent, &worker).is_err());

        let mut zero_cert = proof.clone();
        zero_cert.commit_certificate_digest = Digest32::ZERO;
        assert!(verify(&zero_cert, &spec, policy, &intent, &worker).is_err());

        let mut zero_threshold = spec.clone();
        zero_threshold.quorum_threshold = 0;
        assert!(verify(&proof, &zero_threshold, policy, &intent, &worker).is_err());

        let mut empty_verifiers = spec.clone();
        empty_verifiers.trusted_verifiers.clear();
        assert!(verify(&proof, &empty_verifiers, policy, &intent, &worker).is_err());

        let mut duplicate_key_policy = spec.clone();
        duplicate_key_policy
            .trusted_verifiers
            .insert("verifier-3".into(), keys[0].verifying_key().to_bytes());
        assert!(verify(&proof, &duplicate_key_policy, policy, &intent, &worker).is_err());

        // Chave fraca (ponto de identidade de pequena ordem no Ed25519).
        let mut weak_key_policy = spec.clone();
        weak_key_policy.trusted_verifiers.insert(
            "verifier-3".into(),
            [
                1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0,
            ],
        );
        assert!(verify(&proof, &weak_key_policy, policy, &intent, &worker).is_err());

        // Mais de 64 assinaturas deve falhar em modo fail-closed.
        let mut unbounded_sigs = proof.clone();
        while unbounded_sigs.quorum_signatures.len() <= MAX_QUORUM_VERIFIERS {
            unbounded_sigs
                .quorum_signatures
                .push(proof.quorum_signatures[0].clone());
        }
        assert!(verify(&unbounded_sigs, &spec, policy, &intent, &worker).is_err());
    }

    #[test]
    fn rejects_legacy_payload_with_valid_quorum_signatures_field() {
        let legacy_json = serde_json::json!({
            "intent_digest": Digest32([1u8; 32]),
            "proposal_digest": Digest32([2u8; 32]),
            "verdict_digest": Digest32([3u8; 32]),
            "commit_certificate_digest": Digest32([4u8; 32]),
            "policy_digest": Digest32([5u8; 32]),
            "kernel_mode": "lean4-ffi",
            "verdict_code": 0,
            "approved": true,
            "commit_lamport": 1,
            "valid_quorum_signatures": 2
        });
        assert!(serde_json::from_value::<Lean4RefinementProof>(legacy_json).is_err());
    }
}
