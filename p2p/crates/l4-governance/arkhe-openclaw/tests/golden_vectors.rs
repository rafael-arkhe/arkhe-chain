//! Vetores de referência (golden vectors) para separadores de domínio e hash CBOR canônico
//! do crate `arkhe-openclaw`.

use arkhe_core::{hash_blake3, to_canonical_cbor};
use arkhe_openclaw::bft::{
    BFT_VOTE_DOMAIN, EQUIVOCATION_PROOF_DOMAIN, QUORUM_CERTIFICATE_DOMAIN, VALIDATOR_SET_DOMAIN,
};
use arkhe_openclaw::gate::{
    HUMAN_QUORUM_ATTESTATION_DOMAIN, HUMAN_QUORUM_DOMAIN, HUMAN_QUORUM_REGISTRY_DOMAIN,
    SIGNED_GOVERNANCE_ENVELOPE_DOMAIN, SIGNED_GOVERNANCE_ENVELOPE_RECEIPT_DOMAIN,
    SIGNED_GOVERNANCE_ENVELOPE_VERSION,
};
use arkhe_openclaw::proposal::{ProposalScope, SelfImprovementProposal, PROPOSAL_HASH_DOMAIN};
use arkhe_openclaw::reputation::{JAILED_SET_ROOT_DOMAIN, REPUTATION_STATE_ROOT_DOMAIN};

#[test]
fn test_openclaw_domain_separator_constants_are_canonical() {
    assert_eq!(
        PROPOSAL_HASH_DOMAIN,
        "ARKHE:OPENCLAW:SELF_IMPROVEMENT_PROPOSAL:v2"
    );
    assert_eq!(VALIDATOR_SET_DOMAIN, "ARKHE:OPENCLAW:VALIDATOR_SET:v1");
    assert_eq!(BFT_VOTE_DOMAIN, "ARKHE:OPENCLAW:BFT_VOTE:v2");
    assert_eq!(
        QUORUM_CERTIFICATE_DOMAIN,
        "ARKHE:OPENCLAW:QUORUM_CERTIFICATE:v1"
    );
    assert_eq!(
        EQUIVOCATION_PROOF_DOMAIN,
        "ARKHE:OPENCLAW:EQUIVOCATION_PROOF:v1"
    );
    assert_eq!(
        REPUTATION_STATE_ROOT_DOMAIN,
        "ARKHE:OPENCLAW:REPUTATION_STATE_ROOT:v1"
    );
    assert_eq!(JAILED_SET_ROOT_DOMAIN, "ARKHE:OPENCLAW:JAILED_SET_ROOT:v1");
    assert_eq!(SIGNED_GOVERNANCE_ENVELOPE_VERSION, 2);
    assert_eq!(
        SIGNED_GOVERNANCE_ENVELOPE_DOMAIN,
        "ARKHE:OPENCLAW:SIGNED_GOVERNANCE_ENVELOPE:v2"
    );
    assert_eq!(
        SIGNED_GOVERNANCE_ENVELOPE_RECEIPT_DOMAIN,
        "ARKHE:OPENCLAW:SIGNED_GOVERNANCE_ENVELOPE_RECEIPT:v2"
    );
    assert_eq!(
        HUMAN_QUORUM_REGISTRY_DOMAIN,
        "ARKHE:OPENCLAW:HUMAN_QUORUM_REGISTRY:v1"
    );
    assert_eq!(
        HUMAN_QUORUM_ATTESTATION_DOMAIN,
        "ARKHE:OPENCLAW:HUMAN_QUORUM_ATTESTATION:v2"
    );
    assert_eq!(
        HUMAN_QUORUM_DOMAIN,
        "ARKHE:OPENCLAW:HUMAN_QUORUM_ATTESTATION:v2"
    );
}

#[test]
fn test_self_improvement_proposal_canonical_cbor_golden_vector() {
    let eval_verdict_hash = hash_blake3(b"arkhe-openclaw-golden-verdict-v1");
    let proposal = SelfImprovementProposal::new(
        "agent-alpha".to_string(),
        "Fine-tuned LoRA weights for math reasoning".to_string(),
        "bafk2-blake3-lora-v1".to_string(),
        eval_verdict_hash,
        1_770_000_000,
        ProposalScope::ProtectedWeights,
    );

    assert!(proposal.verify_id());
    assert_eq!(proposal.proposal_id, proposal.compute_id());
    assert_eq!(proposal.proposal_id, proposal.expected_proposal_id());

    // Garante que a serialização AKG-CBOR-v1 da proposta permanece livre de pontos flutuantes.
    let cbor_bytes = to_canonical_cbor(&proposal)
        .expect("serialização AKG-CBOR-v1 de SelfImprovementProposal não deve falhar");
    assert!(!cbor_bytes.is_empty());

    assert_eq!(
        proposal.proposal_id.to_string(),
        "62d5e064abd8e2daf1753fe78b0cf8781f49ccd112d9ef5f2ec69b37ab11b3af",
        "hash canônico da proposta divergiu do vetor de referência"
    );
}
