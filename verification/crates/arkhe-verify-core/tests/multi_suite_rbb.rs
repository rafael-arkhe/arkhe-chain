#![cfg(feature = "rbb-pqc")]
//! Cross-suite golden vector and downgrade rejection tests for `arkhe-verify-core`
//! RBB checkpoints (`profile_id == 1` ML-DSA-44 and `profile_id == 2` ML-DSA-65).

use arkhe_pqc_core::{keygen_ml_dsa_44_from_seed, keygen_ml_dsa_65_from_seed};
use arkhe_verify_core::rbb::{
    trust::{verify_hybrid_with_policy, HybridKey},
    Envelope, Error, Header, MLDSA_CONTEXT, PROFILE_ML_DSA_44, PROFILE_ML_DSA_65,
};
use arkhe_verify_primitives::{
    blake3_bytes, verify_receipt_envelope, EnvelopeError, Fips204Context, MmrProofRef,
    ReceiptEnvelope, SuiteId, SuitePolicy, RECEIPT_ENVELOPE_VERSION_V1,
};
use ed25519_dalek::{Signer as _, SigningKey};

fn sample_header(profile_id: u16, ed_pk: &[u8; 32], ml_pk: &[u8]) -> Header {
    Header {
        protocol_version: 3,
        profile_id,
        anchor_chain_id: [1; 32],
        anchor_genesis_hash: [2; 32],
        registry_address: [3; 20],
        anchor_address: [4; 20],
        org_id: [5; 32],
        power: 1,
        stream_id: [6; 32],
        sequence: 1,
        prev_checkpoint_id: [0; 32],
        first_leaf_index: 0,
        batch_leaf_count: 1,
        total_leaf_count: 1,
        mmr_root: [7; 32],
        batch_manifest_digest: [8; 32],
        policy_digest: [9; 32],
        declared_signed_at: 1_700_000_000,
        source_kind: 1,
        source_network_id: [10; 32],
        source_manifest_digest: [0; 32],
        ed25519_key_id: arkhe_verify_core::rbb::keccak(ed_pk),
        mldsa_key_id: arkhe_verify_core::rbb::keccak(ml_pk),
        keyset_version: 1,
        prev_present: false,
        source_manifest_present: false,
        mmr_profile_digest: [11; 32],
    }
}

#[test]
fn rbb_dispatches_profile_1_mldsa44_and_profile_2_mldsa65_and_blocks_downgrade() {
    let ed_sk = SigningKey::from_bytes(&[0x31u8; 32]);
    let ed_pk = ed_sk.verifying_key().to_bytes();

    // Profile 1: legacy ML-DSA-44
    let (pk44, sk44) = keygen_ml_dsa_44_from_seed(&[0x44u8; 32]);
    let pk44_bytes = pk44.to_bytes().to_vec();
    let h44 = sample_header(PROFILE_ML_DSA_44, &ed_pk, &pk44_bytes);
    assert_eq!(h44.suite_id(), Ok(SuiteId::MlDsa44));
    let id44 = h44.checkpoint_id().expect("id44");
    let ed_sig44 = ed_sk.sign(&id44).to_bytes().to_vec();
    let ml_sig44 = sk44
        .sign_deterministic(&id44, MLDSA_CONTEXT)
        .expect("sign44")
        .to_vec();
    let env44 = Envelope {
        header: h44,
        ed25519_signature: ed_sig44.clone(),
        mldsa_signature: ml_sig44.clone(),
    };
    let encoded44 = env44.encode().expect("encode44");
    assert_eq!(Envelope::decode(&encoded44).expect("decode44"), env44);

    let key44 = HybridKey {
        ed25519: ed_pk,
        mldsa: pk44_bytes,
    };
    // Accepted under RBB compatibility policy, rejected under mldsa65_only (downgrade protection).
    assert_eq!(
        verify_hybrid_with_policy(
            &key44,
            &id44,
            &ed_sig44,
            &ml_sig44,
            MLDSA_CONTEXT,
            SuiteId::MlDsa44,
            &SuitePolicy::rbb_compat(),
        ),
        Ok(())
    );
    assert_eq!(
        verify_hybrid_with_policy(
            &key44,
            &id44,
            &ed_sig44,
            &ml_sig44,
            MLDSA_CONTEXT,
            SuiteId::MlDsa44,
            &SuitePolicy::mldsa65_only(),
        ),
        Err(Error::Profile)
    );

    // Profile 2: ML-DSA-65 (production default)
    let (pk65, sk65) = keygen_ml_dsa_65_from_seed(&[0x65u8; 32]);
    let pk65_bytes = pk65.to_bytes().to_vec();
    let h65 = sample_header(PROFILE_ML_DSA_65, &ed_pk, &pk65_bytes);
    assert_eq!(h65.suite_id(), Ok(SuiteId::MlDsa65));
    let id65 = h65.checkpoint_id().expect("id65");
    let ed_sig65 = ed_sk.sign(&id65).to_bytes().to_vec();
    let ml_sig65 = sk65
        .sign_deterministic(&id65, MLDSA_CONTEXT)
        .expect("sign65")
        .to_vec();
    let env65 = Envelope {
        header: h65,
        ed25519_signature: ed_sig65.clone(),
        mldsa_signature: ml_sig65.clone(),
    };
    let encoded65 = env65.encode().expect("encode65");
    assert_eq!(Envelope::decode(&encoded65).expect("decode65"), env65);

    let key65 = HybridKey {
        ed25519: ed_pk,
        mldsa: pk65_bytes,
    };
    assert_eq!(
        verify_hybrid_with_policy(
            &key65,
            &id65,
            &ed_sig65,
            &ml_sig65,
            MLDSA_CONTEXT,
            SuiteId::MlDsa65,
            &SuitePolicy::mldsa65_only(),
        ),
        Ok(())
    );

    // Versioned multi-suite ReceiptEnvelope golden vector check
    let payload_digest = blake3_bytes(b"arkhe-cross-repo-golden-receipt-v1");
    let mmr = Some(MmrProofRef {
        root: [0x5Au8; 32],
        leaf_index: 1,
        total_leaves: 4,
    });
    let mut receipt65 = ReceiptEnvelope::new_ml_dsa_65(
        Fips204Context::ReceiptEnvelopeV1,
        payload_digest,
        mmr,
        Vec::new(),
    );
    let d65 = receipt65.canonical_digest();
    receipt65.signature = sk65
        .sign_deterministic(&d65, receipt65.context.as_bytes())
        .expect("sign receipt65")
        .to_vec();
    assert_eq!(
        verify_receipt_envelope(&receipt65, &key65.mldsa, &SuitePolicy::mldsa65_only()),
        Ok(d65)
    );

    // Downgrade to MlDsa44 or Ed25519 must fail under SuitePolicy::mldsa65_only()
    let downgrade44 = ReceiptEnvelope {
        version: RECEIPT_ENVELOPE_VERSION_V1,
        suite: SuiteId::MlDsa44,
        context: Fips204Context::RbbEvidenceV3,
        payload_digest,
        mmr_proof: mmr,
        signature: vec![0u8; 2420],
    };
    assert_eq!(
        verify_receipt_envelope(&downgrade44, &key44.mldsa, &SuitePolicy::mldsa65_only()),
        Err(EnvelopeError::DisallowedSuite {
            suite: SuiteId::MlDsa44
        })
    );
}

#[cfg(feature = "slh-dsa")]
#[test]
fn receipt_envelope_verifies_slh_dsa_sha2_128s_and_enforces_suite_policy() {
    let seed = [0x5Au8; arkhe_pqc_core::SLH_DSA_SHA2_128S_SEED_LEN];
    let (pk, sk) = arkhe_pqc_core::keygen_slh_dsa_sha2_128s_from_seed(&seed)
        .expect("keygen slh-dsa-sha2-128s");
    let payload_digest = blake3_bytes(b"arkhe-chain-slh-dsa-sha2-128s-receipt-v1");
    let mut envelope = ReceiptEnvelope {
        version: RECEIPT_ENVELOPE_VERSION_V1,
        suite: SuiteId::SlhDsaSha2_128s,
        context: Fips204Context::ReceiptEnvelopeV1,
        payload_digest,
        mmr_proof: None,
        signature: Vec::new(),
    };
    let digest = envelope.canonical_digest();
    envelope.signature = sk
        .sign_deterministic(&digest, envelope.context.as_bytes())
        .expect("sign slh-dsa-sha2-128s")
        .to_vec();

    let policy = SuitePolicy::from_allowed(&[SuiteId::MlDsa65, SuiteId::SlhDsaSha2_128s]);
    assert_eq!(
        verify_receipt_envelope(&envelope, &pk.to_bytes(), &policy),
        Ok(digest)
    );
    assert_eq!(
        verify_receipt_envelope(&envelope, &pk.to_bytes(), &SuitePolicy::mldsa65_only()),
        Err(EnvelopeError::DisallowedSuite {
            suite: SuiteId::SlhDsaSha2_128s
        })
    );
}
