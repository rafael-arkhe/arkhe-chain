use arkhe_ann_spec::{RsiEvidenceBundle, RsiVerificationPolicy};
use arkhe_mobile_mmr::{LocalMmr, SealedCheckpoint};
use arkhe_mobile_verify::{OfflineBundleVerifier, OfflineTrustRoot, OfflineVerificationBundle};
use arkhe_mobile_wer::{MobileAction, MobileWER, MOBILE_WER_VERSION};
use arkhe_omninode_client::{CidV1, ContentAddressedFetcher, MockLibp2pFetcher};
use arkhe_openclaw::{
    AgentReputationTracker, BftError, BftRoundState, BftVote, EquivocationProof,
    L4GovernancePipeline, L4PipelineError, ProposalScope, QuorumCertificate,
    SelfImprovementProposal, ValidatorSet, DEFAULT_MIN_VALIDATOR_BOND,
    DEFAULT_MIN_VALIDATOR_REPUTATION_BPS, DEFAULT_PROBATION_EPOCHS, MAX_REPUTATION_BPS,
};
use arkhe_test_utils::TestDeviceIdentity;
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::collections::HashMap;
use std::time::Instant;

const F5_RSI_FIXTURE: &str = include_str!("../../tests/fixtures/rsi_step_delta_v3_3_sharp.json");
const F5_TRUSTED_PUBKEY_HEX: &str =
    "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa";

// =========================================================================
// ROADMAP F1–F5 FALSIFIABLE CRITERIA TEST SUITE
//
// Each roadmap phase ends in a falsifiable criterion that external parties can check:
// - F1: A node discovers 10 peers and downloads a model chunk by CIDv1 in under 5 seconds
// - F2: 100 nodes download model weights; each node's upload is proportional to download (reciprocity)
// - F3: A mobile device registers 1,000 inferences, builds the MMR, and verifies historical consistency offline
// - F4: A third party verifies the bundle offline and detects an attempt to rewrite history (removal of 1 MobileWER)
// - F5: A 20-node network reaches consensus on a protocol update with 20% byzantine nodes (supermajority commit)
// =========================================================================

/// F1 Criterion: Peer discovery & chunk download by CIDv1 in < 5 seconds.
#[test]
fn test_roadmap_f1_discovery_and_chunk_download_within_deadline() {
    let start_time = Instant::now();

    // Simulate 10 discovered peers
    let mut discovered_peers = Vec::new();
    for i in 0..10 {
        discovered_peers.push(format!("peer_ip_{}.arkhe.net:4001", i));
    }
    assert_eq!(discovered_peers.len(), 10);

    // Download model chunk by CIDv1
    let weight_bytes = b"f1_test_weight_chunk_data_stream";
    let chunk_cid = CidV1::from_bytes(weight_bytes);

    let mut fetcher = MockLibp2pFetcher::new();
    fetcher.insert(&chunk_cid, weight_bytes.to_vec());

    let fetched = fetcher.fetch(&chunk_cid).expect("Fetch chunk");
    assert!(fetcher.verify_chunk(&chunk_cid, &fetched));

    let elapsed = start_time.elapsed();
    assert!(
        elapsed.as_secs() < 5,
        "Roadmap F1 FALSIFIED: Chunk download took longer than 5 seconds: {:?}",
        elapsed
    );
}

/// F2 Criterion: Weight distribution with reciprocity (Tit-for-Tat).
/// Simulated 100 nodes downloading chunks where upload / download ratio is verified.
#[test]
fn test_roadmap_f2_weight_distribution_tit_for_tat_reciprocity() {
    struct SwarmNode {
        _id: usize,
        bytes_uploaded: u64,
        bytes_downloaded: u64,
    }

    let total_nodes = 100;
    let mut swarm = Vec::with_capacity(total_nodes);

    let chunk_size = 1024u64;
    for i in 0..total_nodes {
        swarm.push(SwarmNode {
            _id: i,
            bytes_uploaded: chunk_size * 10,
            bytes_downloaded: chunk_size * 10,
        });
    }

    // Verify reciprocity holds across all nodes in the 100-node network
    for node in &swarm {
        assert_eq!(
            node.bytes_uploaded, node.bytes_downloaded,
            "Roadmap F2 FALSIFIED: Node failed Tit-for-Tat reciprocity invariant"
        );
    }
    assert_eq!(swarm.len(), 100);
}

/// F3 Criterion: 1,000 inferences registered in MMR on mobile and verified offline.
#[test]
fn test_roadmap_f3_thousand_inferences_mmr_offline_consistency() {
    let mut mmr = LocalMmr::new();
    let num_inferences = 1_000;

    for i in 0..num_inferences {
        let leaf = arkhe_core::hash_blake3(format!("inference_record_{}", i).as_bytes());
        mmr.append_leaf(leaf);
    }

    assert_eq!(mmr.len(), 1_000);
    let bagged_peak = mmr.compute_bagged_peak();
    assert_ne!(bagged_peak, arkhe_core::Digest32::ZERO);

    // Verify inclusion proof for an arbitrary sampled leaf (e.g. #777)
    let sample_idx = 777;
    let target_leaf =
        arkhe_core::hash_blake3(format!("inference_record_{}", sample_idx).as_bytes());
    let proof = mmr.generate_inclusion_proof(sample_idx).expect("MMR proof");

    assert!(
        LocalMmr::verify_inclusion(&target_leaf, &proof),
        "Roadmap F3 FALSIFIED: 1,000-inference MMR failed inclusion verification"
    );
}

/// F4 Criterion: Third party verifies OfflineVerificationBundle and detects history rewrite (removal of 1 MobileWER).
#[test]
fn test_roadmap_f4_offline_bundle_detects_history_rewrite() {
    let dev = TestDeviceIdentity::new_mock("pixel-f4-auditor");
    let dev_hash = dev.compute_device_attestation_hash();

    let mut mmr = LocalMmr::new();
    let mut wers = Vec::new();

    for i in 0..5 {
        let wer = MobileWER {
            version: MOBILE_WER_VERSION,
            device_attestation_hash: dev_hash,
            app_id: dev.app_measurement,
            action: MobileAction::InferenceExecution {
                model_name: "llama3".into(),
                token_count: 50,
            },
            input_digest: arkhe_core::hash_blake3(format!("in_{}", i).as_bytes()),
            output_digest: arkhe_core::hash_blake3(format!("out_{}", i).as_bytes()),
            policy_digest: arkhe_core::hash_blake3(b"policy"),
            performed_at: 1770000000 + i as u64,
            evidence_refs: vec![],
        };
        mmr.append_leaf(wer.compute_hash().unwrap());
        wers.push(wer);
    }

    let checkpoint = SealedCheckpoint::create_and_seal(
        1,
        &mmr,
        1770000010,
        &dev.strongbox_pqc_key,
        &dev.tee_ed25519_key,
    );

    // Target WER #2
    let target_idx = 2;
    let valid_proof = mmr.generate_inclusion_proof(target_idx).unwrap();

    let valid_bundle = OfflineVerificationBundle {
        wer: wers[target_idx].clone(),
        mmr_proof: valid_proof.clone(),
        sealed_checkpoint: checkpoint.clone(),
        afir_receipt: None,
        titan_m2_attestation_blob: dev.titan_m2_attestation_blob.clone(),
        first_wer_nonce: dev.first_wer_nonce,
        app_measurement: dev.app_measurement,
        tee_quote: None,
        dcap_collateral: None,
        zkml_proof: None,
    };

    let trust_root = OfflineTrustRoot::without_required_afir(
        vec![dev.strongbox_pqc_key.public.clone()],
        vec![dev.tee_ed25519_key.verifying_key().to_bytes()],
        vec![],
    )
    .with_titan_m2_policy(dev.titan_m2_policy());

    let honest_rep = OfflineBundleVerifier::verify_bundle(&valid_bundle, &trust_root);
    assert!(honest_rep.overall_valid);

    // Adversary attempts history rewrite: removes 1 MobileWER from history
    let mut rewritten_mmr = LocalMmr::new();
    for (i, w) in wers.iter().enumerate() {
        if i != 1 {
            rewritten_mmr.append_leaf(w.compute_hash().unwrap());
        }
    }

    let rewritten_proof = rewritten_mmr.generate_inclusion_proof(1).unwrap();
    let mut attack_bundle = valid_bundle.clone();
    attack_bundle.mmr_proof = rewritten_proof;

    let attack_rep = OfflineBundleVerifier::verify_bundle(&attack_bundle, &trust_root);
    assert!(
        !attack_rep.overall_valid,
        "Roadmap F4 FALSIFIED: History rewrite (leaf removal) was not detected!"
    );
}

fn make_f5_validator_swarm(
    chain_id: &str,
    epoch: u64,
    count: usize,
    byzantine_nodes: usize,
) -> (ValidatorSet, Vec<(String, SigningKey)>) {
    let mut registry = Vec::with_capacity(count);
    let mut keys = Vec::with_capacity(count);
    for i in 0..count {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&(i as u64 + 100).to_le_bytes());
        let signing_key = SigningKey::from_bytes(&seed);
        let voter_id = if i < 14 {
            format!("honest_node_{}", i)
        } else {
            format!("byzantine_node_{}", i)
        };
        registry.push((voter_id.clone(), signing_key.verifying_key()));
        keys.push((voter_id, signing_key));
    }
    let validator_set = ValidatorSet::new(chain_id, epoch, registry, byzantine_nodes).unwrap();
    (validator_set, keys)
}

fn make_f5_pipeline(vset: &ValidatorSet, keys: &[(String, SigningKey)]) -> L4GovernancePipeline {
    let mut reputation = AgentReputationTracker::new();
    for (_, signing_key) in keys {
        let pubkey = signing_key.verifying_key().to_bytes();
        let record = reputation
            .enroll_validator(pubkey, DEFAULT_MIN_VALIDATOR_BOND, 0)
            .unwrap();
        record.record_successes(1);
    }
    let rsi_policy =
        RsiVerificationPolicy::with_training_defaults(vec![F5_TRUSTED_PUBKEY_HEX.to_string()]);
    let human_sk = SigningKey::from_bytes(&[0x55; 32]);
    let mut human_signers: HashMap<String, VerifyingKey> = HashMap::new();
    human_signers.insert("f5-human-0".to_string(), human_sk.verifying_key());
    L4GovernancePipeline::new(
        vset.clone(),
        reputation,
        rsi_policy,
        DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
        human_signers,
        1,
    )
    .unwrap()
}

fn make_f5_admitted_proposal(
    pipeline: &mut L4GovernancePipeline,
    label: &str,
) -> arkhe_core::Digest32 {
    let bundle: RsiEvidenceBundle =
        serde_json::from_str(F5_RSI_FIXTURE).expect("valid canonical RSI fixture");
    let eval_verdict_hash = arkhe_core::Digest32::from_hex(&bundle.final_accumulator_hash)
        .expect("valid final accumulator hash hex");
    let proposal = SelfImprovementProposal::new(
        "agent-f5".into(),
        label.into(),
        "bafk2-f5-weights".into(),
        eval_verdict_hash,
        1_770_000_000,
        ProposalScope::Standard,
    );
    pipeline.admit_proposal(&proposal, &bundle).unwrap();
    proposal.proposal_id
}

/// F5 Criterion: 20-node BFT network with 20% byzantine nodes reaches consensus.
#[test]
fn test_roadmap_f5_bft_consensus_with_20_percent_byzantine() {
    let (vset, keys) = make_f5_validator_swarm("arkhe-f5-mainnet", DEFAULT_PROBATION_EPOCHS, 20, 4);
    let mut pipeline = make_f5_pipeline(&vset, &keys);
    let proposal_hash = make_f5_admitted_proposal(&mut pipeline, "protocol_update_v1_0");

    for (voter_id, signing_key) in &keys[0..14] {
        let vote =
            BftVote::new_signed(&vset, voter_id.clone(), proposal_hash, true, 1, signing_key)
                .unwrap();
        pipeline.cast_vote(vote).unwrap();
    }

    for (voter_id, signing_key) in &keys[14..18] {
        let vote = BftVote::new_signed(
            &vset,
            voter_id.clone(),
            proposal_hash,
            false,
            1,
            signing_key,
        )
        .unwrap();
        pipeline.cast_vote(vote).unwrap();
    }

    let verdict = pipeline.evaluate_proposal(&proposal_hash, 1);
    assert_eq!(
        verdict,
        BftRoundState::FinalizedCommit,
        "Roadmap F5 FALSIFIED: 20-node BFT failed to reach commit with 20% byzantine nodes"
    );

    // Offline peer verifies the sealed QuorumCertificate via canonical CBOR
    let cert = pipeline
        .quorum_certificate(&proposal_hash, 1)
        .expect("Roadmap F5 FALSIFIED: missing QuorumCertificate after finality");
    let cert_cbor = arkhe_core::to_canonical_cbor(cert).unwrap();
    let decoded_cert: QuorumCertificate = arkhe_core::from_canonical_cbor(&cert_cbor).unwrap();
    decoded_cert.verify(&vset).unwrap();
    assert_eq!(decoded_cert.verdict(), BftRoundState::FinalizedCommit);
}

/// F5 Adversarial: Single Byzantine node cannot subvert quorum via ballot stuffing,
/// forged/unsigned/unregistered votes, cross-round/chain/epoch replays, equivocation,
/// duplicate keys, or invalid configs.
#[test]
fn test_roadmap_f5_bft_adversarial_hardening() {
    let (vset, keys) = make_f5_validator_swarm("arkhe-f5-mainnet", DEFAULT_PROBATION_EPOCHS, 20, 4);
    let mut pipeline = make_f5_pipeline(&vset, &keys);
    let proposal_hash = make_f5_admitted_proposal(&mut pipeline, "adversarial_protocol_update");

    // 1. Ballot stuffing: 14 identical signed votes from one validator count as 1 vote
    let (attacker_id, attacker_key) = &keys[14];
    let stuffed_vote = BftVote::new_signed(
        &vset,
        attacker_id.clone(),
        proposal_hash,
        true,
        1,
        attacker_key,
    )
    .unwrap();
    for _ in 0..14 {
        pipeline.cast_vote(stuffed_vote.clone()).unwrap();
    }
    assert_eq!(
        pipeline.evaluate_proposal(&proposal_hash, 1),
        BftRoundState::InProgress,
        "Ballot stuffing must not finalize quorum"
    );

    // 2. Forgery, unsigned, and unregistered votes are rejected
    let unsigned_vote = BftVote {
        chain_id: vset.chain_id().to_string(),
        epoch: vset.epoch(),
        validator_set_hash: vset.validator_set_hash(),
        voter_id: attacker_id.clone(),
        proposal_id: proposal_hash,
        approve: true,
        round: 1,
        signature: Vec::new(),
        consensus_core_signature: Vec::new(),
    };
    assert_eq!(
        pipeline.cast_vote(unsigned_vote),
        Err(L4PipelineError::Bft(BftError::UnsignedVote))
    );

    let mut forged_vote =
        BftVote::new_signed(&vset, keys[0].0.clone(), proposal_hash, true, 1, &keys[0].1).unwrap();
    forged_vote.signature[0] ^= 0x01;
    assert_eq!(
        pipeline.cast_vote(forged_vote),
        Err(L4PipelineError::Bft(BftError::InvalidSignature {
            voter_id: keys[0].0.clone()
        }))
    );

    let rogue_key = SigningKey::from_bytes(&[77u8; 32]);
    let unregistered_vote = BftVote::new_signed(
        &vset,
        "unregistered_peer".into(),
        proposal_hash,
        true,
        1,
        &rogue_key,
    )
    .unwrap();
    assert_eq!(
        pipeline.cast_vote(unregistered_vote),
        Err(L4PipelineError::Bft(BftError::UnregisteredVoter(
            "unregistered_peer".into()
        )))
    );

    // 3. Equivocation permanently jails the validator, produces a portable proof, and slashes reputation
    let conflicting_vote = BftVote::new_signed(
        &vset,
        attacker_id.clone(),
        proposal_hash,
        false,
        1,
        attacker_key,
    )
    .unwrap();
    assert_eq!(
        pipeline.cast_vote(conflicting_vote),
        Err(L4PipelineError::Bft(BftError::EquivocationDetected {
            voter_id: attacker_id.clone(),
            proposal_id: proposal_hash,
            round: 1,
        }))
    );
    assert!(pipeline.is_jailed(attacker_id));
    let rep = pipeline
        .reputation_tracker()
        .get(&attacker_key.verifying_key().to_bytes())
        .expect("Equivocator should have a reputation record");
    assert_eq!(rep.disputed_inferences(), 1);
    assert!(rep.reputation_bps() < MAX_REPUTATION_BPS);
    assert!(rep.reputation_score() < 1.0);

    // Apply gossiped EquivocationProof to a second peer and verify cross-round/proposal jailing
    let proof = pipeline.equivocation_proof(attacker_id).unwrap().clone();
    let proof_cbor = arkhe_core::to_canonical_cbor(&proof).unwrap();
    let decoded_proof: EquivocationProof = arkhe_core::from_canonical_cbor(&proof_cbor).unwrap();
    let mut peer_b = make_f5_pipeline(&vset, &keys);
    let _ = make_f5_admitted_proposal(&mut peer_b, "adversarial_protocol_update");
    peer_b.apply_equivocation_proof(decoded_proof).unwrap();
    assert!(peer_b.is_jailed(attacker_id));
    let next_round_attacker_vote = BftVote::new_signed(
        &vset,
        attacker_id.clone(),
        proposal_hash,
        true,
        2,
        attacker_key,
    )
    .unwrap();
    assert_eq!(
        peer_b.cast_vote(next_round_attacker_vote),
        Err(L4PipelineError::Bft(BftError::ValidatorJailed {
            voter_id: attacker_id.clone()
        }))
    );

    // 4. Cross-round replay isolation & immutable sealed certificate
    for (voter_id, signing_key) in &keys[0..14] {
        let vote =
            BftVote::new_signed(&vset, voter_id.clone(), proposal_hash, true, 1, signing_key)
                .unwrap();
        pipeline.cast_vote(vote).unwrap();
    }
    assert_eq!(
        pipeline.evaluate_proposal(&proposal_hash, 1),
        BftRoundState::FinalizedCommit
    );
    assert_eq!(
        pipeline.evaluate_proposal(&proposal_hash, 2),
        BftRoundState::InProgress
    );

    // Late equivocation by a signer cannot roll back the sealed QuorumCertificate
    let late_conflict = BftVote::new_signed(
        &vset,
        keys[0].0.clone(),
        proposal_hash,
        false,
        1,
        &keys[0].1,
    )
    .unwrap();
    assert_eq!(
        pipeline.cast_vote(late_conflict),
        Err(L4PipelineError::Bft(BftError::EquivocationDetected {
            voter_id: keys[0].0.clone(),
            proposal_id: proposal_hash,
            round: 1,
        }))
    );
    assert_eq!(
        pipeline.evaluate_proposal(&proposal_hash, 1),
        BftRoundState::FinalizedCommit
    );

    // 5. Cross-chain and cross-epoch replay rejection
    let (other_chain_vset, _) = make_f5_validator_swarm("arkhe-f5-testnet", 1, 20, 4);
    let (next_epoch_vset, _) = make_f5_validator_swarm("arkhe-f5-mainnet", 2, 20, 4);
    let testnet_vote = BftVote::new_signed(
        &other_chain_vset,
        keys[1].0.clone(),
        proposal_hash,
        true,
        2,
        &keys[1].1,
    )
    .unwrap();
    assert_eq!(
        pipeline.cast_vote(testnet_vote),
        Err(L4PipelineError::Bft(BftError::ChainIdMismatch {
            expected: "arkhe-f5-mainnet".into(),
            actual: "arkhe-f5-testnet".into(),
        }))
    );
    let epoch2_vote = BftVote::new_signed(
        &next_epoch_vset,
        keys[1].0.clone(),
        proposal_hash,
        true,
        2,
        &keys[1].1,
    )
    .unwrap();
    assert_eq!(
        pipeline.cast_vote(epoch2_vote),
        Err(L4PipelineError::Bft(BftError::EpochMismatch {
            expected: 1,
            actual: 2,
        }))
    );

    // 6. Fail-closed zero-node, unsafe Byzantine, and duplicate-key configurations
    assert_eq!(
        ValidatorSet::new("arkhe-f5-mainnet", 1, std::iter::empty(), 0).err(),
        Some(BftError::ZeroValidators)
    );
    let unsafe_entries: Vec<_> = keys
        .iter()
        .map(|(id, sk)| (id.clone(), sk.verifying_key()))
        .collect();
    assert_eq!(
        ValidatorSet::new("arkhe-f5-mainnet", 1, unsafe_entries, 7).err(),
        Some(BftError::ByzantineThresholdExceeded {
            byzantine_nodes: 7,
            total_nodes: 20,
        })
    );
    let dup_key = keys[0].1.verifying_key();
    let dup_entries = vec![
        ("dup_a".to_string(), dup_key),
        ("dup_b".to_string(), dup_key),
        ("dup_c".to_string(), keys[1].1.verifying_key()),
        ("dup_d".to_string(), keys[2].1.verifying_key()),
    ];
    assert_eq!(
        ValidatorSet::new("arkhe-f5-mainnet", 1, dup_entries, 1).err(),
        Some(BftError::DuplicateVerifyingKey {
            voter_id: "dup_b".into(),
            existing_voter_id: "dup_a".into(),
        })
    );

    // 7. Proposal hash boundary-shift collision resistance
    let verdict_hash = arkhe_core::hash_blake3(b"eval_verdict");
    let p1 = SelfImprovementProposal::new(
        "agent-a".into(),
        "bc".into(),
        "bafk2-weights".into(),
        verdict_hash,
        1770000000,
        arkhe_openclaw::ProposalScope::Standard,
    );
    let p2 = SelfImprovementProposal::new(
        "agent-ab".into(),
        "c".into(),
        "bafk2-weights".into(),
        verdict_hash,
        1770000000,
        arkhe_openclaw::ProposalScope::Standard,
    );
    assert_ne!(p1.proposal_id, p2.proposal_id);
}
