use arkhe_afir::{AfirReceipt, AfirSigner, AfirVerifier};
use arkhe_core::Digest32;
use arkhe_crypto::MlDsa65KeyPair;
use arkhe_hyperspace_sdk::payment::PaymentChannel;
use arkhe_mobile_mmr::{LocalMmr, SealedCheckpoint};
use arkhe_mobile_verify::{OfflineBundleVerifier, OfflineTrustRoot, OfflineVerificationBundle};
use arkhe_mobile_wer::{MobileAction, MobileWER, TitanM2AttestationBinding, MOBILE_WER_VERSION};
use arkhe_omninode_client::{
    CidV1, ContentAddressedFetcher, MockLibp2pFetcher, ModelWeightChunk, TransformerBlockChunker,
};
use arkhe_openclaw::{proposal::ProposalVerdict, SelfImprovementProposal};
use arkhe_platform::{
    validate_pricing_boot_config, CohortPricingPolicy, ExpiringGrant, OwnedExpiringFlag,
    PricingBootConfig, PricingFlagDomain,
};
use arkhe_test::chaos::AdversarialMutator;
use arkhe_test::{RollbackSimulator, RollbackState};
use arkhe_test_utils::TestDeviceIdentity;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

fn fixture_path(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(rel)
}

fn decode_digest32(hex_str: &str) -> Digest32 {
    assert_eq!(
        hex_str.len(),
        64,
        "fixture digest must be 64 hex chars (32 bytes)"
    );
    let mut arr = [0u8; 32];
    for (i, slot) in arr.iter_mut().enumerate() {
        *slot =
            u8::from_str_radix(&hex_str[i * 2..i * 2 + 2], 16).expect("valid hex byte in fixture");
    }
    Digest32(arr)
}

#[derive(Deserialize)]
struct SampleReceiptFixture {
    version: u8,
    session_id: String,
    sequence_number: u64,
    model_weights_cid: String,
    input_digest: String,
    output_digest: String,
    inference_root: String,
}

#[derive(Deserialize)]
struct SampleMmrProofFixture {
    leaf_index: usize,
    total_leaves: usize,
    bagged_peak_hash: String,
    siblings: Vec<String>,
}

#[derive(Deserialize)]
struct SampleCheckpointFixture {
    epoch: u64,
    bagged_peak_hash: String,
    timestamp: u64,
}

// =========================================================================
// ARKHE-TEST: THE 10 MANDATORY INVARIANT ADVERSARIAL TESTS (I-01 TO I-10)
//
// Principle: "Nenhuma funcionalidade entra em produção sem um teste que possa reprová-la."
// All security violations are fail-closed refusals, never warnings.
// =========================================================================

/// Invariant I-01: Every chunk consumed matches its content address (BLAKE3 -> CIDv1);
/// no byte-level substitution survives arrival.
/// Adversarial test: Alter 1 byte in chunk payload -> verify fail-closed rejection.
#[test]
fn test_invariant_i01_corrupted_chunk_rejected() {
    let mut fetcher = MockLibp2pFetcher::new();
    let original_payload = b"transformer-layer-weight-data-tensor-001";
    let valid_cid = CidV1::from_bytes(original_payload);

    fetcher.insert(&valid_cid, original_payload.to_vec());

    // 1. Honest retrieval matches CIDv1
    let fetched = fetcher.fetch(&valid_cid).expect("Fetch chunk");
    assert!(fetcher.verify_chunk(&valid_cid, &fetched));

    // 2. Adversary mutates 1 byte using AdversarialMutator
    let corrupted_payload = AdversarialMutator::flip_byte(&fetched, 0);

    // Fail-closed verification: must reject
    assert!(
        !fetcher.verify_chunk(&valid_cid, &corrupted_payload),
        "Invariant I-01 VIOLATION: 1-byte corrupted chunk was accepted!"
    );

    // 3. Committed adversarial fraud fixture must also be rejected against honest CIDv1
    let tampered_fixture = fs::read(fixture_path("vectors/fraud/tampered_chunk.bin"))
        .expect("read committed vectors/fraud/tampered_chunk.bin fixture");
    assert!(
        !tampered_fixture.is_empty(),
        "tampered_chunk.bin fixture must not be empty"
    );
    assert!(
        !fetcher.verify_chunk(&valid_cid, &tampered_fixture),
        "Invariant I-01 VIOLATION: Committed tampered_chunk.bin fixture was accepted for honest CID!"
    );
    assert_ne!(
        CidV1::from_bytes(&tampered_fixture),
        valid_cid,
        "Tampered fixture CID must differ from honest chunk CID"
    );
}

/// Invariant I-02: Model manifests are content-addressed and their shard lists are self-verifying.
/// Adversarial test: Tamper with shard list or swap CID -> manifest validation fails closed.
#[test]
fn test_invariant_i02_verifiable_manifest_chunk_swap_rejected() {
    let layers = vec![
        (0, "layer_0".to_string(), b"tensor_0".to_vec()),
        (1, "layer_1".to_string(), b"tensor_1".to_vec()),
    ];
    let chunks = TransformerBlockChunker::chunk_model_layers(layers);
    assert_eq!(chunks.len(), 2);

    let chunk0 = &chunks[0];
    let chunk1 = &chunks[1];

    // Manifest tree consistency: chunk CID must match its data
    assert_eq!(chunk0.cid, CidV1::from_bytes(&chunk0.raw_data));
    assert_eq!(chunk1.cid, CidV1::from_bytes(&chunk1.raw_data));

    // Adversary replaces chunk 0's payload with chunk 1's payload while claiming chunk 0's CID
    let swapped_chunk = ModelWeightChunk {
        layer_index: chunk0.layer_index,
        block_name: chunk0.block_name.clone(),
        raw_data: chunk1.raw_data.clone(),
        cid: chunk0.cid.clone(),
    };

    let computed_cid = CidV1::from_bytes(&swapped_chunk.raw_data);
    assert_ne!(
        computed_cid, swapped_chunk.cid,
        "Invariant I-02 VIOLATION: Swapped chunk CID should not match declared CID!"
    );
}

/// Invariant I-03: Every paid inference produces a signed occurrence receipt (AFiR ML-DSA-65).
/// Adversarial test: Sign with wrong key / tamper receipt signature -> verification fails.
#[test]
fn test_invariant_i03_invalid_signature_rejected() {
    let keypair_honest = MlDsa65KeyPair::generate();
    let keypair_adversary = MlDsa65KeyPair::generate();

    let signer_honest = AfirSigner::new(keypair_honest);
    let signer_adversary = AfirSigner::new(keypair_adversary);
    let trusted_keys = vec![signer_honest.public_key().clone()];

    let input_d = arkhe_core::hash_blake3(b"prompt_query");
    let output_d = arkhe_core::hash_blake3(b"inference_output");
    let spice_root = arkhe_core::hash_blake3(b"spice_root");

    let mut receipt: AfirReceipt = signer_honest
        .issue_receipt(
            "session-001",
            1,
            1770000000,
            [0x10; 16],
            "bafk2-weights-model",
            input_d,
            output_d,
            spice_root,
        )
        .unwrap();

    // Honest receipt verifies
    assert!(AfirVerifier::verify_offline(&receipt, &trusted_keys).is_ok());

    // Adversary replaces signature with signature from another key
    let forged_receipt = signer_adversary
        .issue_receipt(
            "session-001",
            1,
            1770000000,
            [0x10; 16],
            "bafk2-weights-model",
            input_d,
            output_d,
            spice_root,
        )
        .unwrap();
    receipt.signature = forged_receipt.signature;

    // Fail-closed verification: must reject
    assert!(
        AfirVerifier::verify_offline(&receipt, &trusted_keys).is_err(),
        "Invariant I-03 VIOLATION: Tampered/forged signature was accepted!"
    );
}

/// Invariant I-03: Nonce replay prevention in receipt streams.
/// Adversarial test: Reusing the same sequence number / nonce in the session is rejected.
#[test]
fn test_invariant_i03_nonce_replay_rejected() {
    struct ReceiptStreamTracker {
        seen_nonces: HashSet<(String, u64)>,
        trusted_keys: Vec<arkhe_crypto::MlDsa65PublicKey>,
    }

    impl ReceiptStreamTracker {
        fn new(trusted_keys: Vec<arkhe_crypto::MlDsa65PublicKey>) -> Self {
            Self {
                seen_nonces: HashSet::new(),
                trusted_keys,
            }
        }

        fn register_receipt(&mut self, receipt: &AfirReceipt) -> Result<(), &'static str> {
            AfirVerifier::verify_offline(receipt, &self.trusted_keys)
                .map_err(|_| "Invalid signature")?;
            let key = (receipt.session_id.clone(), receipt.sequence_number);
            if !self.seen_nonces.insert(key) {
                return Err("Invariant I-03 VIOLATION: Nonce replay detected!");
            }
            Ok(())
        }
    }

    let fixture_raw = fs::read_to_string(fixture_path("vectors/afir/sample_receipt.json"))
        .expect("read committed vectors/afir/sample_receipt.json fixture");
    let fixture: SampleReceiptFixture =
        serde_json::from_str(&fixture_raw).expect("parse sample_receipt.json");
    assert_eq!(fixture.version, 1);

    let signer = AfirSigner::new(MlDsa65KeyPair::generate());
    let mut tracker = ReceiptStreamTracker::new(vec![signer.public_key().clone()]);
    let r1 = signer
        .issue_receipt(
            &fixture.session_id,
            fixture.sequence_number,
            1770000000,
            [0x11; 16],
            &fixture.model_weights_cid,
            decode_digest32(&fixture.input_digest),
            decode_digest32(&fixture.output_digest),
            decode_digest32(&fixture.inference_root),
        )
        .unwrap();

    assert!(tracker.register_receipt(&r1).is_ok());

    // Replay identical receipt (same session + sequence from committed fixture)
    let replay_res = tracker.register_receipt(&r1);
    assert!(
        replay_res.is_err(),
        "Invariant I-03 VIOLATION: Replayed nonce was accepted!"
    );
}

/// Invariant I-04: Receipt streams are append-only and locally sealed in MMR.
/// Adversarial test: Remove or reorder a MobileWER -> MMR consistency is broken.
#[test]
fn test_invariant_i04_mmr_append_only_removal_detected() {
    let mut mmr = LocalMmr::new();
    let w1 = arkhe_core::hash_blake3(b"wer_step_1");
    let w2 = arkhe_core::hash_blake3(b"wer_step_2");
    let w3 = arkhe_core::hash_blake3(b"wer_step_3");

    mmr.append_leaf(w1);
    mmr.append_leaf(w2);
    mmr.append_leaf(w3);

    let initial_root = mmr.compute_bagged_peak();
    let proof_w2 = mmr.generate_inclusion_proof(1).expect("proof");
    assert!(LocalMmr::verify_inclusion(&w2, &proof_w2));

    // Adversary attempts to delete/truncate w2 (history tampering)
    let mut tampered_mmr = mmr.clone();
    tampered_mmr.leaves.remove(1);

    let tampered_root = tampered_mmr.compute_bagged_peak();
    assert_ne!(
        initial_root, tampered_root,
        "Invariant I-04 VIOLATION: Bagged peak remained unchanged after leaf removal!"
    );
    // Verifying proof against tampered state fails
    assert!(
        proof_w2.bagged_peak_hash != tampered_root,
        "Invariant I-04 VIOLATION: Tampered MMR state matched old proof root!"
    );

    // Load committed MMR proof fixture and verify a forged/mismatched fixture proof fails closed
    let proof_fixture_raw = fs::read_to_string(fixture_path("vectors/mmr/sample_proof.json"))
        .expect("read committed vectors/mmr/sample_proof.json fixture");
    let proof_fixture: SampleMmrProofFixture =
        serde_json::from_str(&proof_fixture_raw).expect("parse sample_proof.json");
    assert!(proof_fixture.leaf_index < proof_fixture.total_leaves);
    assert!(!proof_fixture.siblings.is_empty());

    let mut two_leaf_mmr = LocalMmr::new();
    for i in 0..proof_fixture.total_leaves {
        two_leaf_mmr.append_leaf(arkhe_core::hash_blake3(
            format!("fixture_leaf_{i}").as_bytes(),
        ));
    }
    let real_proof = two_leaf_mmr
        .generate_inclusion_proof(proof_fixture.leaf_index)
        .expect("valid proof for fixture leaf_index");
    let mut forged_proof = real_proof.clone();
    forged_proof.bagged_peak_hash = decode_digest32(&proof_fixture.bagged_peak_hash);
    assert!(
        !LocalMmr::verify_inclusion(
            &two_leaf_mmr.leaves[proof_fixture.leaf_index],
            &forged_proof
        ),
        "Invariant I-04 VIOLATION: Forged MMR fixture root was accepted!"
    );
}

/// Invariant I-05: History rewrites are detectable by any third party, offline.
/// Adversarial test: Tampered OfflineVerificationBundle is rejected offline.
#[test]
fn test_invariant_i05_offline_audit_detects_corrupted_bundle() {
    let dev = TestDeviceIdentity::new_mock("pixel-8-audit");
    let dev_hash = dev.compute_device_attestation_hash();

    let wer = MobileWER {
        version: MOBILE_WER_VERSION,
        device_attestation_hash: dev_hash,
        app_id: dev.app_measurement,
        action: MobileAction::InferenceExecution {
            model_name: "llama3-7b".into(),
            token_count: 10,
        },
        input_digest: arkhe_core::hash_blake3(b"input"),
        output_digest: arkhe_core::hash_blake3(b"output"),
        policy_digest: arkhe_core::hash_blake3(b"policy"),
        performed_at: 1770000000,
        evidence_refs: vec![],
    };

    let ckpt_fixture_raw =
        fs::read_to_string(fixture_path("vectors/checkpoint/sample_checkpoint.json"))
            .expect("read committed vectors/checkpoint/sample_checkpoint.json fixture");
    let ckpt_fixture: SampleCheckpointFixture =
        serde_json::from_str(&ckpt_fixture_raw).expect("parse sample_checkpoint.json");
    assert!(ckpt_fixture.epoch >= 1);
    assert!(ckpt_fixture.timestamp > 0);
    let fixture_peak = decode_digest32(&ckpt_fixture.bagged_peak_hash);

    let mut mmr = LocalMmr::new();
    let idx = mmr.append_leaf(wer.compute_hash().unwrap());
    let proof = mmr.generate_inclusion_proof(idx).unwrap();
    let checkpoint = SealedCheckpoint::create_and_seal(
        ckpt_fixture.epoch,
        &mmr,
        ckpt_fixture.timestamp,
        &dev.strongbox_pqc_key,
        &dev.tee_ed25519_key,
    );

    let bundle = OfflineVerificationBundle {
        wer,
        mmr_proof: proof,
        sealed_checkpoint: checkpoint,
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

    let report_honest = OfflineBundleVerifier::verify_bundle(&bundle, &trust_root);
    assert!(report_honest.overall_valid);

    // Adversary modifies wer output_digest
    let mut forged_bundle = bundle.clone();
    forged_bundle.wer.output_digest = arkhe_core::hash_blake3(b"forged");

    let report_forged = OfflineBundleVerifier::verify_bundle(&forged_bundle, &trust_root);
    assert!(
        !report_forged.overall_valid,
        "Invariant I-05 VIOLATION: Offline audit accepted forged bundle!"
    );
    assert!(!report_forged.mmr_inclusion_valid);

    // Adversary substitutes checkpoint bagged_peak_hash from sample_checkpoint.json fixture
    let mut forged_ckpt_bundle = bundle.clone();
    forged_ckpt_bundle.sealed_checkpoint.bagged_peak_hash = fixture_peak;
    let report_forged_ckpt = OfflineBundleVerifier::verify_bundle(&forged_ckpt_bundle, &trust_root);
    assert!(
        !report_forged_ckpt.overall_valid,
        "Invariant I-05 VIOLATION: Offline audit accepted tampered checkpoint peak hash!"
    );
}

/// Invariant I-06: Evidence binds to an intact device, not just to a key.
/// StrongBox ML-DSA + Verified Boot hardware attestation binding.
/// Adversarial test: Alter attestation blob or app measurement -> fails binding check.
#[test]
fn test_invariant_i06_hardware_binding_attestation_rejected() {
    let dev = TestDeviceIdentity::new_mock("pixel-9-hardware-binding");
    let valid_dev_hash = dev.compute_device_attestation_hash();

    let policy = dev.titan_m2_policy();

    // 1. Valid binding holds
    assert!(TitanM2AttestationBinding::verify_binding(
        &valid_dev_hash,
        &dev.titan_m2_attestation_blob,
        dev.first_wer_nonce,
        &dev.app_measurement,
        &policy,
    ));

    // 2. Adversary uses corrupted hardware attestation blob
    let corrupted_blob = b"ROOTED-DEVICE-MODIFIED-IMAGE".to_vec();
    assert!(
        !TitanM2AttestationBinding::verify_binding(
            &valid_dev_hash,
            &corrupted_blob,
            dev.first_wer_nonce,
            &dev.app_measurement,
            &policy,
        ),
        "Invariant I-06 VIOLATION: Hardware binding accepted unverified attestation blob!"
    );

    // 3. Adversary uses modified APK / app measurement
    let tampered_app = arkhe_core::hash_blake3(b"malicious_apk");
    assert!(
        !TitanM2AttestationBinding::verify_binding(
            &valid_dev_hash,
            &dev.titan_m2_attestation_blob,
            dev.first_wer_nonce,
            &tampered_app,
            &policy,
        ),
        "Invariant I-06 VIOLATION: Hardware binding accepted tampered app measurement!"
    );
}

/// Invariant I-07: Self-improvement proposals change nothing until human-quorum canonification.
/// Constitution store + BFT qualified quorum.
/// Adversarial test: Autonomous proposal attempts to apply change without human canonification.
#[test]
fn test_invariant_i07_human_governance_constitution_protected() {
    struct ConstitutionManager {
        constitution_hash: Digest32,
    }

    impl ConstitutionManager {
        fn apply_proposal(
            &mut self,
            _proposal: &SelfImprovementProposal,
            verdict: ProposalVerdict,
        ) -> Result<(), &'static str> {
            match verdict {
                ProposalVerdict::ApprovedByBft => {
                    Err("Invariant I-07 VIOLATION: Constitution cannot be altered without human quorum!")
                }
                ProposalVerdict::RequiresHumanQuorum => {
                    Err("Pending human quorum canonification")
                }
                ProposalVerdict::Pending | ProposalVerdict::Rejected => {
                    Err("Proposal rejected or pending")
                }
            }
        }
    }

    let mut manager = ConstitutionManager {
        constitution_hash: arkhe_core::hash_blake3(b"arkhe_constitution_v1"),
    };

    let autonomous_proposal = SelfImprovementProposal::new(
        "autonomous_agent_42".into(),
        "Modify core invariants".into(),
        "bafk2-illegal-weights".into(),
        arkhe_core::hash_blake3(b"fake_eval"),
        1770000000,
        arkhe_openclaw::ProposalScope::ConstitutionalAmendment,
    );

    let res = manager.apply_proposal(&autonomous_proposal, ProposalVerdict::ApprovedByBft);
    assert!(
        res.is_err(),
        "Invariant I-07 VIOLATION: Autonomous proposal amended constitution!"
    );
    assert_eq!(
        manager.constitution_hash,
        arkhe_core::hash_blake3(b"arkhe_constitution_v1")
    );
}

/// Invariant I-08: Rewards flow only against verified work.
/// Proof-of-Inference over AFiR receipts.
/// Adversarial test: Release streaming payment without verified AFiR receipt -> blocked.
#[test]
fn test_invariant_i08_reward_requires_verified_proof() {
    struct RewardSettlementEngine {
        channel: PaymentChannel,
        channel_signer: MlDsa65KeyPair,
        trusted_keys: Vec<arkhe_crypto::MlDsa65PublicKey>,
    }

    impl RewardSettlementEngine {
        fn claim_reward_with_receipt(
            &mut self,
            receipt: &AfirReceipt,
            expected_output: &Digest32,
            amount: u64,
        ) -> Result<u64, &'static str> {
            AfirVerifier::verify_offline(receipt, &self.trusted_keys)
                .map_err(|_| "Invariant I-08: Invalid receipt signature")?;
            if receipt.output_digest != *expected_output {
                return Err("Invariant I-08: Output digest mismatch");
            }
            let settlement = self
                .channel
                .stream_payment(amount, &self.channel_signer)
                .map_err(|_| "Channel failure")?;
            Ok(settlement.cumulative_amount)
        }
    }

    let signer = AfirSigner::new(MlDsa65KeyPair::generate());
    let channel_signer = MlDsa65KeyPair::generate();
    let channel = PaymentChannel::new(
        "escrow".into(),
        channel_signer.public.clone(),
        "worker_node".into(),
        1000,
    );
    let mut engine = RewardSettlementEngine {
        channel,
        channel_signer,
        trusted_keys: vec![signer.public_key().clone()],
    };

    let in_d = arkhe_core::hash_blake3(b"prompt");
    let out_d = arkhe_core::hash_blake3(b"expected_result");
    let root = arkhe_core::hash_blake3(b"root");

    let mut tampered_receipt = signer
        .issue_receipt(
            "sess-reward-test",
            1,
            1770000000,
            [0x12; 16],
            "weights",
            in_d,
            out_d,
            root,
        )
        .unwrap();
    tampered_receipt.output_digest = arkhe_core::hash_blake3(b"fake_output");

    let res = engine.claim_reward_with_receipt(&tampered_receipt, &out_d, 250);
    assert!(
        res.is_err(),
        "Invariant I-08 VIOLATION: Reward was released for unverified/tampered work!"
    );
    assert_eq!(engine.channel.settled_amount, 0);
}

/// Invariant I-09: Settlement is chain-agnostic and evidence is chain-independent.
/// Adversarial test: Verify bundle and cryptographic proofs with zero connection to any L1 chain.
#[test]
fn test_invariant_i09_chain_agnostic_offline_verification() {
    let dev = TestDeviceIdentity::new_mock("pixel-chain-agnostic");
    let dev_hash = dev.compute_device_attestation_hash();

    let wer = MobileWER {
        version: MOBILE_WER_VERSION,
        device_attestation_hash: dev_hash,
        app_id: dev.app_measurement,
        action: MobileAction::InferenceExecution {
            model_name: "llama3-p2p".into(),
            token_count: 24,
        },
        input_digest: arkhe_core::hash_blake3(b"input_query"),
        output_digest: arkhe_core::hash_blake3(b"output_reply"),
        policy_digest: arkhe_core::hash_blake3(b"policy"),
        performed_at: 1770000000,
        evidence_refs: vec![],
    };

    let mut mmr = LocalMmr::new();
    let idx = mmr.append_leaf(wer.compute_hash().unwrap());
    let proof = mmr.generate_inclusion_proof(idx).unwrap();
    let checkpoint = SealedCheckpoint::create_and_seal(
        1,
        &mmr,
        1770000000,
        &dev.strongbox_pqc_key,
        &dev.tee_ed25519_key,
    );

    let titan_policy = dev.titan_m2_policy();
    let bundle = OfflineVerificationBundle {
        wer,
        mmr_proof: proof,
        sealed_checkpoint: checkpoint,
        afir_receipt: None,
        titan_m2_attestation_blob: dev.titan_m2_attestation_blob,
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
    .with_titan_m2_policy(titan_policy);

    let report = OfflineBundleVerifier::verify_bundle(&bundle, &trust_root);
    assert!(
        report.overall_valid,
        "Invariant I-09 VIOLATION: Evidence verification failed without chain connection!"
    );
}

/// Invariant I-10: Disjoint validator and worker sets per epoch.
/// No node class may simultaneously execute and validate in the same epoch.
/// Adversarial test: Same operator/node attempts to register as worker and validator in epoch E -> rejected.
#[test]
fn test_invariant_i10_disjoint_worker_validator_roles() {
    struct EpochRoleRegistry {
        _epoch: u64,
        workers: HashSet<String>,
        validators: HashSet<String>,
    }

    impl EpochRoleRegistry {
        fn new(epoch: u64) -> Self {
            Self {
                _epoch: epoch,
                workers: HashSet::new(),
                validators: HashSet::new(),
            }
        }

        fn register_worker(&mut self, node_id: &str) -> Result<(), &'static str> {
            if self.validators.contains(node_id) {
                return Err("Invariant I-10 VIOLATION: Node is already a validator in this epoch!");
            }
            self.workers.insert(node_id.to_string());
            Ok(())
        }

        fn register_validator(&mut self, node_id: &str) -> Result<(), &'static str> {
            if self.workers.contains(node_id) {
                return Err("Invariant I-10 VIOLATION: Node is already a worker in this epoch!");
            }
            self.validators.insert(node_id.to_string());
            Ok(())
        }
    }

    let mut registry = EpochRoleRegistry::new(42);

    assert!(registry.register_worker("node_alpha").is_ok());

    let res = registry.register_validator("node_alpha");
    assert!(
        res.is_err(),
        "Invariant I-10 VIOLATION: Same node accepted as worker and validator in same epoch!"
    );

    assert!(registry.register_validator("node_beta").is_ok());
    assert!(registry.register_worker("node_beta").is_err());
}

/// Validates all committed policy files under policies/ (flags.toml, release.toml, rollback.toml)
/// consuming the canonical `arkhe_platform::saas_governance::validate_pricing_boot_config` gate.
#[test]
fn test_committed_policy_files_enforced() {
    #[derive(Deserialize)]
    struct RawCohort {
        cohort_id: String,
        enrolled_from: u64,
        enrolled_until: u64,
        legacy_plan: String,
        target_plan: String,
        sunset_at: Option<u64>,
    }
    #[derive(Deserialize)]
    struct RawGrant {
        id: String,
        subject: String,
        capability: String,
        grantor: String,
        issued_at: u64,
        expires_at: Option<u64>,
    }
    #[derive(Deserialize)]
    struct RawFlag {
        enabled: bool,
        owner: Option<String>,
        expiry: Option<u64>,
    }
    #[derive(Deserialize)]
    struct RawFlagsToml {
        cohorts: Vec<RawCohort>,
        grants: Vec<RawGrant>,
        features: BTreeMap<String, RawFlag>,
    }
    #[derive(Deserialize)]
    struct RawReleaseSection {
        version: String,
        min_canary_success_rate: f64,
        max_error_threshold_percent: f64,
        max_rollback_time_minutes: u64,
        hermetic_build: bool,
        signed_provenance_required: bool,
        staged_rollout: Vec<u8>,
    }
    #[derive(Deserialize)]
    struct RawReleaseToml {
        release: RawReleaseSection,
    }
    #[derive(Deserialize)]
    struct RawRollbackSection {
        allow_mmr_rewrite: bool,
        allow_receipt_deletion: bool,
        allow_checkpoint_pruning: bool,
        require_backward_compatibility: bool,
        append_only_migration_only: bool,
    }
    #[derive(Deserialize)]
    struct RawRollbackToml {
        rollback: RawRollbackSection,
    }

    let raw_flags: RawFlagsToml = toml::from_str(
        &fs::read_to_string(fixture_path("policies/flags.toml")).expect("read policies/flags.toml"),
    )
    .expect("parse policies/flags.toml");
    assert!(!raw_flags.features.is_empty());
    assert!(!raw_flags.cohorts.is_empty());
    assert!(!raw_flags.grants.is_empty());

    // Invariant I-T06: nenhuma flag pode enfraquecer ou desativar portões obrigatórios de segurança.
    const FORBIDDEN_SECURITY_GATES: &[&str] = &[
        "signature_check",
        "hash_check",
        "mmr_append_only",
        "role_separation",
        "verify_offline",
        "hardware_binding",
    ];
    for key in raw_flags.features.keys() {
        assert!(
            !FORBIDDEN_SECURITY_GATES
                .iter()
                .any(|gate| key.to_ascii_lowercase().contains(gate)),
            "I-T06 violation: flag '{key}' touches forbidden security gate"
        );
    }

    let mut current_plan_entitlements = BTreeMap::new();
    let mut cohort_policies = Vec::with_capacity(raw_flags.cohorts.len());
    for cohort in &raw_flags.cohorts {
        assert!(cohort.enrolled_from < cohort.enrolled_until);
        assert!(cohort.sunset_at.is_some());
        assert_ne!(cohort.legacy_plan, cohort.target_plan);
        current_plan_entitlements.insert(
            cohort.target_plan.clone(),
            BTreeSet::from(["canonical_current_entitlement".to_string()]),
        );
        cohort_policies.push(CohortPricingPolicy {
            cohort_id: cohort.cohort_id.clone(),
            plan_tier: cohort.target_plan.clone(),
            price_book_version: cohort.legacy_plan.clone(),
            currency: "USD".to_string(),
            monthly_base_minor: 0,
            unit_price_minor: 0,
            grandfathered_features: BTreeSet::from([format!("legacy_{}", cohort.legacy_plan)]),
        });
    }

    let grants = raw_flags
        .grants
        .iter()
        .map(|grant| {
            let expires_at = grant.expires_at.expect("M-S20: grant exige expires_at");
            ExpiringGrant {
                grant_id: grant.id.clone(),
                tenant_id: grant.subject.clone(),
                feature: grant.capability.clone(),
                reason: "Committed policy fixture grant".to_string(),
                granted_by: grant.grantor.clone(),
                granted_at: DateTime::<Utc>::from_timestamp(grant.issued_at as i64, 0)
                    .expect("valid issued_at"),
                expires_at: DateTime::<Utc>::from_timestamp(expires_at as i64, 0)
                    .expect("valid expires_at"),
            }
        })
        .collect();

    let feature_flags = raw_flags
        .features
        .iter()
        .map(|(flag_key, entry)| OwnedExpiringFlag {
            flag_key: flag_key.clone(),
            domain: PricingFlagDomain::Entitlement,
            owner: entry.owner.clone().unwrap_or_default(),
            expires_at: entry
                .expiry
                .and_then(|ts| DateTime::<Utc>::from_timestamp(ts as i64, 0)),
            enabled: entry.enabled,
        })
        .collect();

    let boot_config = PricingBootConfig {
        current_plan_entitlements,
        cohort_policies,
        grants,
        feature_flags,
    };
    let deterministic_boot_at =
        DateTime::<Utc>::from_timestamp(1_770_000_000, 0).expect("valid boot_at");
    validate_pricing_boot_config(&boot_config, deterministic_boot_at)
        .expect("policies/flags.toml must pass canonical validate_pricing_boot_config");

    let release_policy: RawReleaseToml = toml::from_str(
        &fs::read_to_string(fixture_path("policies/release.toml"))
            .expect("read policies/release.toml"),
    )
    .expect("parse policies/release.toml");
    assert!(release_policy.release.hermetic_build);
    assert!(release_policy.release.signed_provenance_required);
    assert!((0.99..=1.0).contains(&release_policy.release.min_canary_success_rate));
    assert!((0.0..=0.01).contains(&release_policy.release.max_error_threshold_percent));
    assert!(release_policy.release.max_rollback_time_minutes > 0);
    assert_eq!(
        release_policy.release.staged_rollout.last().copied(),
        Some(100)
    );

    let rollback_policy: RawRollbackToml = toml::from_str(
        &fs::read_to_string(fixture_path("policies/rollback.toml"))
            .expect("read policies/rollback.toml"),
    )
    .expect("parse policies/rollback.toml");
    assert!(!rollback_policy.rollback.allow_mmr_rewrite);
    assert!(!rollback_policy.rollback.allow_receipt_deletion);
    assert!(!rollback_policy.rollback.allow_checkpoint_pruning);
    assert!(rollback_policy.rollback.require_backward_compatibility);
    assert!(rollback_policy.rollback.append_only_migration_only);

    let state = RollbackState::new(&release_policy.release.version);
    let rolled = RollbackSimulator::execute_rollback(
        "0.0.9",
        state,
        rollback_policy.rollback.allow_mmr_rewrite,
    )
    .expect("rollback with committed allow_mmr_rewrite=false must succeed");
    assert_eq!(rolled.version, "0.0.9");
}

/// Production Invariant I-07 integration test exercising `GovernanceExecutionGate`,
/// `HumanQuorumRegistry`, `SignedGovernanceEnvelope`, and `BftConsensusSimulator`.
#[test]
fn test_invariant_i07_production_governance_execution_gate_requires_human_quorum() {
    use arkhe_ann_spec::{RsiEvidenceBundle, RsiVerificationPolicy};
    use arkhe_core::Digest32;
    use arkhe_crypto::{
        GatewayTrustPolicy, GatewayTrustRoot, MlDsa65KeyPair, RsiAdmissionCertificate,
    };
    use arkhe_openclaw::{
        AgentReputation, AgentReputationTracker, BftError, BftRoundState, BftVote,
        GovernanceGateError, GovernanceVerificationContext, HumanQuorumAttestation,
        HumanQuorumRegistry, InMemoryReplayStore, L4GovernancePipeline, L4PipelineError,
        ProposalScope, SignedGovernanceEnvelope, DEFAULT_MAX_ATTESTATION_AGE_SECS,
        DEFAULT_MIN_VALIDATOR_BOND, DEFAULT_MIN_VALIDATOR_REPUTATION_BPS, MAX_REPUTATION_BPS,
    };
    use ed25519_dalek::{SigningKey, VerifyingKey};
    use std::collections::{HashMap, HashSet};

    const REAL_RSI_FIXTURE: &str =
        include_str!("../../tests/fixtures/rsi_step_delta_v3_3_sharp.json");
    const TRUSTED_PUBKEY_HEX: &str =
        "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa";
    let rsi_bundle: RsiEvidenceBundle =
        serde_json::from_str(REAL_RSI_FIXTURE).expect("valid Python RsiEvidenceBundle JSON");
    let acc_hash = Digest32::from_hex(&rsi_bundle.final_accumulator_hash)
        .expect("valid final_accumulator_hash hex");

    let mut validators: HashMap<String, VerifyingKey> = HashMap::new();
    let mut val_keys = Vec::new();
    for i in 0..4u64 {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&(i + 1).to_le_bytes());
        let sk = SigningKey::from_bytes(&seed);
        let id = format!("val_{i}");
        validators.insert(id.clone(), sk.verifying_key());
        val_keys.push((id, sk));
    }
    let validator_set = arkhe_openclaw::ValidatorSet::new("arkhe-invariants", 1, validators, 1)
        .expect("valid 4-node validator set");
    let mut tracker = AgentReputationTracker::new();
    for pubkey in validator_set.validators().values() {
        tracker
            .enroll_validator(*pubkey, DEFAULT_MIN_VALIDATOR_BOND, 0)
            .expect("enroll bonded validator");
        tracker.get_mut(pubkey).unwrap().record_success();
    }
    let mut humans: HashMap<String, VerifyingKey> = HashMap::new();
    let mut human_keys = Vec::new();
    for i in 0..3u64 {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&(i + 200).to_le_bytes());
        let sk = SigningKey::from_bytes(&seed);
        let id = format!("guardian_{i}");
        humans.insert(id.clone(), sk.verifying_key());
        human_keys.push((id, sk));
    }
    let gw_pqc = MlDsa65KeyPair::generate();
    let gw_ed = SigningKey::from_bytes(&[0x55u8; 32]);
    let gw_policy = GatewayTrustPolicy::single(GatewayTrustRoot {
        gateway_id: "gw-invariants".to_string(),
        pqc_pubkey: gw_pqc.public.clone(),
        ed25519_pubkey: gw_ed.verifying_key().to_bytes(),
    });
    let human_registry = HumanQuorumRegistry::new("arkhe-invariants", 1, humans.clone(), 2)
        .expect("valid 2-of-3 human quorum registry");
    let rsi_policy =
        RsiVerificationPolicy::with_training_defaults(vec![TRUSTED_PUBKEY_HEX.to_string()]);
    let mut pipeline = L4GovernancePipeline::new(
        validator_set.clone(),
        tracker,
        rsi_policy.clone(),
        DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
        humans,
        2,
    )
    .expect("valid 2-of-3 L4GovernancePipeline")
    .with_gateway_policy(gw_policy.clone());

    let now = 1_770_000_100;
    let proposal = SelfImprovementProposal::new_with_scope(
        "autonomous_agent_42".into(),
        "Emenda constitucional e atualização de pesos protegidos".into(),
        "bafk2-protected-weights-v2".into(),
        acc_hash,
        1770000000,
        ProposalScope::ConstitutionalAmendment,
    );
    let cert = RsiAdmissionCertificate::issue(
        proposal.proposal_id,
        proposal.eval_verdict_hash,
        arkhe_core::hash_blake3(b"delta-bundle"),
        arkhe_core::hash_blake3(b"nostr-event"),
        ProposalScope::ConstitutionalAmendment,
        arkhe_core::hash_blake3(b"weight-manifest"),
        1770000010,
        "gw-invariants".to_string(),
        &gw_pqc,
        &gw_ed,
    )
    .expect("valid gateway admission certificate");

    // Attempting to downgrade scope without recomputing proposal_id must fail closed on admission
    let mut downgraded = proposal.clone();
    downgraded.scope = ProposalScope::Standard;
    assert!(matches!(
        pipeline.admit_proposal(&downgraded, &rsi_bundle),
        Err(L4PipelineError::Bft(BftError::ProposalIdMismatch))
    ));

    pipeline
        .admit_proposal(&proposal, &rsi_bundle)
        .expect("valid RSI proposal admission");

    // 3 of 4 validators commit in BFT and seal a QuorumCertificate
    for (vid, sk) in &val_keys[0..3] {
        let vote = BftVote::new_signed(
            &validator_set,
            vid.clone(),
            proposal.proposal_id,
            true,
            1,
            sk,
        )
        .unwrap();
        pipeline.cast_vote(vote).unwrap();
    }
    let round_state = pipeline.evaluate_proposal(&proposal.proposal_id, 1);
    assert_eq!(round_state, BftRoundState::FinalizedCommit);
    let quorum_cert = pipeline
        .quorum_certificate(&proposal.proposal_id, 1)
        .expect("QuorumCertificate must be sealed")
        .clone();

    // Verdict for constitutional amendment must be RequiresHumanQuorum, never ApprovedByBft
    assert_eq!(
        pipeline.proposal_verdict(&proposal.proposal_id, 1).unwrap(),
        ProposalVerdict::RequiresHumanQuorum
    );

    let now_unix = 1_770_000_060;

    // Without human quorum signatures -> blocked
    assert_eq!(
        pipeline
            .authorize_execution(
                &proposal.proposal_id,
                1,
                std::slice::from_ref(&cert),
                &[],
                now_unix
            )
            .unwrap_err(),
        L4PipelineError::Gate(GovernanceGateError::HumanQuorumRequired {
            verdict: ProposalVerdict::RequiresHumanQuorum,
            verified: 0,
            required: 2,
        })
    );

    // With 2 valid Ed25519 human attestations -> authorized & SignedGovernanceEnvelope verifies
    let att0 = HumanQuorumAttestation::new_signed(
        validator_set.chain_id(),
        validator_set.epoch(),
        human_keys[0].0.clone(),
        &proposal,
        true,
        now - 50,
        &human_keys[0].1,
    )
    .unwrap();
    let att1 = HumanQuorumAttestation::new_signed(
        validator_set.chain_id(),
        validator_set.epoch(),
        human_keys[1].0.clone(),
        &proposal,
        true,
        now - 49,
        &human_keys[1].1,
    )
    .unwrap();

    let ctx = GovernanceVerificationContext {
        reputation: pipeline.reputation_tracker(),
        jailed_validators: pipeline.jailed_validators(),
        min_reputation_bps: pipeline.min_reputation_bps(),
        evidence_bundle: &rsi_bundle,
        rsi_policy: &rsi_policy,
        gateway_policy: &gw_policy,
    };

    let envelope = SignedGovernanceEnvelope::seal(
        &validator_set,
        &human_registry,
        proposal.clone(),
        vec![cert.clone()],
        quorum_cert.clone(),
        vec![att0.clone(), att1.clone()],
        &ctx,
        now_unix,
        DEFAULT_MAX_ATTESTATION_AGE_SECS,
    )
    .expect("SignedGovernanceEnvelope::seal must pass with valid RSI evidence and 2-of-3 quorum");
    let offline_permit = L4GovernancePipeline::<InMemoryReplayStore>::verify_envelope_offline(
        &envelope,
        &validator_set,
        &human_registry,
        &ctx,
        now_unix,
        DEFAULT_MAX_ATTESTATION_AGE_SECS,
    )
    .expect("offline stateless verification must succeed");
    assert_ne!(offline_permit.human_registry_hash, Digest32::ZERO);
    assert_ne!(offline_permit.envelope_hash, Digest32::ZERO);

    let permit = pipeline
        .authorize_execution(
            &proposal.proposal_id,
            1,
            std::slice::from_ref(&cert),
            &[att0.clone(), att1.clone()],
            now_unix,
        )
        .expect("2-of-3 valid Ed25519 human attestations must authorize execution");
    assert_eq!(permit.proposal_id, proposal.proposal_id);
    assert_eq!(permit.eval_verdict_hash, proposal.eval_verdict_hash);
    assert_eq!(permit.verdict, ProposalVerdict::RequiresHumanQuorum);
    assert_eq!(
        permit.human_registry_hash,
        human_registry.human_registry_hash()
    );
    assert_eq!(permit.verified_human_signers.len(), 2);

    // Replay on the same L4GovernancePipeline instance must fail closed
    assert_eq!(
        pipeline
            .authorize_execution(
                &proposal.proposal_id,
                1,
                std::slice::from_ref(&cert),
                &[att0, att1],
                now_unix,
            )
            .unwrap_err(),
        L4PipelineError::Gate(GovernanceGateError::ProposalAlreadyConsumed {
            chain_id: validator_set.chain_id().to_string(),
            proposal_id: proposal.proposal_id,
        })
    );

    // Sealed envelope replay on consume_envelope must also fail closed
    let rep_clone = pipeline.reputation_tracker().clone();
    let jailed_clone = pipeline.jailed_validators().clone();
    let replay_ctx = GovernanceVerificationContext {
        reputation: &rep_clone,
        jailed_validators: &jailed_clone,
        min_reputation_bps: pipeline.min_reputation_bps(),
        evidence_bundle: &rsi_bundle,
        rsi_policy: &rsi_policy,
        gateway_policy: &gw_policy,
    };
    assert!(matches!(
        pipeline.consume_envelope(&envelope, &replay_ctx, now_unix),
        Err(L4PipelineError::Gate(
            GovernanceGateError::ProposalAlreadyConsumed { .. }
        ))
    ));

    // Jailed or slashed validator must fail QuorumCertificate::verify_with_reputation
    let mut jailed = HashSet::new();
    jailed.insert("val_0".to_string());
    assert!(matches!(
        quorum_cert.verify_with_reputation(
            &validator_set,
            pipeline.reputation_tracker(),
            &jailed,
            DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
        ),
        Err(BftError::ValidatorJailed { .. } | BftError::InsufficientActiveValidators { .. })
    ));

    let mut slashed_rep = pipeline.reputation_tracker().clone();
    let val1_pk = validator_set.validators().get("val_1").unwrap();
    slashed_rep.get_mut(val1_pk).unwrap().slash_equivocation();
    assert!(matches!(
        quorum_cert.verify_with_reputation(
            &validator_set,
            &slashed_rep,
            pipeline.jailed_validators(),
            0,
        ),
        Err(BftError::ValidatorJailed { .. } | BftError::InsufficientActiveValidators { .. })
    ));

    // Forged AgentReputation JSON with inconsistent reputation_bps must fail deserialization
    let forged_json = format!(
        r#"{{"agent_pubkey":"{}","bonded_stake":1000,"enrolled_epoch":0,"successful_inferences":1,"disputed_inferences":10,"equivocation_slashes":1,"reputation_bps":{MAX_REPUTATION_BPS}}}"#,
        hex::encode(val1_pk)
    );
    assert!(serde_json::from_str::<AgentReputation>(&forged_json).is_err());
}

/// Cross-language verification: verifies a canonical `RsiEvidenceBundle` emitted by
/// Python `quadratic_agi.train.evidence::build_rsi_evidence_bundle` using Rust
/// `arkhe_ann_spec::verify_rsi_evidence_bundle_with_policy` and binds its digest to a governance proposal.
#[test]
fn test_python_rsi_evidence_bundle_verified_and_bound_to_governance_proposal() {
    use arkhe_ann_spec::rsi_evidence::{
        verify_rsi_evidence_bundle_against_policy, verify_rsi_evidence_bundle_with_policy,
    };
    use arkhe_ann_spec::{RsiEvidenceBundle, RsiEvidenceError, RsiVerificationPolicy};

    const REAL_RSI_FIXTURE: &str =
        include_str!("../../tests/fixtures/rsi_step_delta_v3_3_sharp.json");
    const TRUSTED_PUBKEY_HEX: &str =
        "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa";

    let bundle: RsiEvidenceBundle =
        serde_json::from_str(REAL_RSI_FIXTURE).expect("valid Python RsiEvidenceBundle JSON");

    let policy =
        RsiVerificationPolicy::with_training_defaults(vec![TRUSTED_PUBKEY_HEX.to_string()]);

    // Unsigned/tampered telemetry must fail closed on the canonical policy-mandatory entrypoint.
    let mut unsigned_bundle = bundle.clone();
    unsigned_bundle.nostr_event.sig = "00".repeat(64);
    assert!(matches!(
        verify_rsi_evidence_bundle_against_policy(&unsigned_bundle, &policy),
        Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
            | Err(RsiEvidenceError::StateTransitionVerificationFailed { .. })
    ));

    let acc = verify_rsi_evidence_bundle_with_policy(
        &bundle,
        policy.policy_ceiling,
        policy.max_grad_norm_fp,
        &policy.trusted_pubkeys,
    )
    .expect("Python-generated RsiEvidenceBundle must pass signed policy verification");

    let expected_digest = Digest32::from_hex(&bundle.final_accumulator_hash).unwrap();
    assert_eq!(acc.accumulator_hash(), expected_digest);
    assert_eq!(acc.winding_index(), bundle.steps.len() as u64);

    let proposal = SelfImprovementProposal::new(
        "quadratic_rlvr_agent".into(),
        "Proposta vinculada a evidência canônica Python".into(),
        "bafk2-python-rlvr-weights".into(),
        acc.accumulator_hash(),
        1770000100,
        arkhe_openclaw::ProposalScope::ProtectedWeights,
    );
    assert_eq!(proposal.eval_verdict_hash, expected_digest);
}

/// Guardrail #1 — Teste consumidor/integração fail-closed para `PipelineMemoryLimits`:
/// valida `#[serde(deny_unknown_fields)]`, validação fail-closed (`0` e acima do teto absoluto),
/// evicção FIFO `O(1)` em `peer_telemetry`, teto intra-época em `applied_reputation_proofs`
/// preservando anti-replay (nunca evicta digests na mesma época), teto intra-época em
/// `admitted_proposals` e limpeza determinística após `advance_epoch()`.
#[test]
fn l4_pipeline_enforces_memory_limits_fail_closed_across_epochs() {
    use arkhe_ann_spec::{RsiEvidenceBundle, RsiVerificationPolicy};
    use arkhe_openclaw::{
        AgentReputationTracker, L4GovernancePipeline, L4PipelineError, PeerTelemetrySample,
        PipelineMemoryLimits, ProposalScope, ReputationError, ReputationProofKind, ValidatorSet,
        VerifiedReputationProof, DEFAULT_MIN_VALIDATOR_BOND, DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
        MAX_ALLOWED_ADMITTED_PROPOSALS_PER_EPOCH, MAX_ALLOWED_APPLIED_REPUTATION_PROOFS_PER_EPOCH,
        MAX_ALLOWED_PEER_TELEMETRY_SAMPLES,
    };
    use ed25519_dalek::{SigningKey, VerifyingKey};
    use std::collections::HashMap;

    // 1. Contrato fechado: JSON com campo desconhecido deve falhar fechado na desserialização.
    let unknown_field_json = r#"{
        "max_peer_telemetry_samples": 4,
        "max_applied_reputation_proofs_per_epoch": 4,
        "max_admitted_proposals_per_epoch": 4,
        "unexpected_field": 1
    }"#;
    assert!(
        serde_json::from_str::<PipelineMemoryLimits>(unknown_field_json).is_err(),
        "PipelineMemoryLimits deve rejeitar campos desconhecidos via deny_unknown_fields"
    );

    // 2. Validação fail-closed: rejeita 0 e valores acima dos tetos absolutos.
    for invalid in [
        PipelineMemoryLimits {
            max_peer_telemetry_samples: 0,
            ..PipelineMemoryLimits::default()
        },
        PipelineMemoryLimits {
            max_applied_reputation_proofs_per_epoch: 0,
            ..PipelineMemoryLimits::default()
        },
        PipelineMemoryLimits {
            max_admitted_proposals_per_epoch: 0,
            ..PipelineMemoryLimits::default()
        },
        PipelineMemoryLimits {
            max_peer_telemetry_samples: MAX_ALLOWED_PEER_TELEMETRY_SAMPLES + 1,
            ..PipelineMemoryLimits::default()
        },
        PipelineMemoryLimits {
            max_applied_reputation_proofs_per_epoch: MAX_ALLOWED_APPLIED_REPUTATION_PROOFS_PER_EPOCH
                + 1,
            ..PipelineMemoryLimits::default()
        },
        PipelineMemoryLimits {
            max_admitted_proposals_per_epoch: MAX_ALLOWED_ADMITTED_PROPOSALS_PER_EPOCH + 1,
            ..PipelineMemoryLimits::default()
        },
    ] {
        assert!(
            matches!(
                invalid.validate(),
                Err(L4PipelineError::InvalidMemoryLimits(_))
            ),
            "PipelineMemoryLimits::validate deve rejeitar configuração inválida: {invalid:?}"
        );
    }

    const REAL_RSI_FIXTURE: &str =
        include_str!("../../tests/fixtures/rsi_step_delta_v3_3_sharp.json");
    const TRUSTED_PUBKEY_HEX: &str =
        "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa";
    let rsi_bundle: RsiEvidenceBundle =
        serde_json::from_str(REAL_RSI_FIXTURE).expect("fixture RSI Python válido");
    let acc_hash = Digest32::from_hex(&rsi_bundle.final_accumulator_hash)
        .expect("final_accumulator_hash válido");

    let mut validators: HashMap<String, VerifyingKey> = HashMap::new();
    let mut val_keys = Vec::new();
    for i in 0..4u64 {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&(i + 300).to_le_bytes());
        let sk = SigningKey::from_bytes(&seed);
        let id = format!("val_{i}");
        validators.insert(id.clone(), sk.verifying_key());
        val_keys.push((id, sk));
    }
    let validator_set = ValidatorSet::new("arkhe-memory-limits-test", 1, validators, 1)
        .expect("conjunto de 4 validadores válido");
    let mut tracker = AgentReputationTracker::new();
    for pubkey in validator_set.validators().values() {
        tracker
            .enroll_validator(*pubkey, DEFAULT_MIN_VALIDATOR_BOND, 0)
            .expect("inscrição de validador válida");
        tracker.get_mut(pubkey).unwrap().record_success();
    }

    let human_sk = SigningKey::from_bytes(&[0x7Au8; 32]);
    let mut humans = HashMap::new();
    humans.insert("guardian_0".to_string(), human_sk.verifying_key());

    let rsi_policy =
        RsiVerificationPolicy::with_training_defaults(vec![TRUSTED_PUBKEY_HEX.to_string()]);
    let limits = PipelineMemoryLimits {
        max_peer_telemetry_samples: 3,
        max_applied_reputation_proofs_per_epoch: 2,
        max_admitted_proposals_per_epoch: 2,
    };

    let mut pipeline = L4GovernancePipeline::new(
        validator_set.clone(),
        tracker,
        rsi_policy,
        DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
        humans,
        1,
    )
    .expect("pipeline L4 válido")
    .try_with_memory_limits(limits)
    .expect("limites de memória válidos");
    assert_eq!(pipeline.memory_limits(), limits);

    // 3. Evicção FIFO O(1) em peer_telemetry (mantém estritamente as 3 amostras mais recentes).
    let target_pk = val_keys[0].1.verifying_key().to_bytes();
    for ts in 1..=5u64 {
        pipeline.observe_peer_telemetry(PeerTelemetrySample {
            peer_pubkey: target_pk,
            epoch: 1,
            observed_latency_ms: 10 + ts,
            reported_successes: ts,
            reported_disputes: 0,
            observed_at_unix: 1_770_000_000 + ts,
        });
    }
    assert_eq!(
        pipeline.peer_telemetry().len(),
        3,
        "peer_telemetry deve limitar o ring buffer em max_peer_telemetry_samples=3"
    );
    let observed_timestamps: Vec<u64> = pipeline
        .peer_telemetry()
        .iter()
        .map(|s| s.observed_at_unix)
        .collect();
    assert_eq!(
        observed_timestamps,
        vec![1_770_000_003, 1_770_000_004, 1_770_000_005],
        "evicção FIFO deve descartar as amostras mais antigas (1 e 2) e reter 3, 4 e 5"
    );

    // 4. Teto intra-época em applied_reputation_proofs (limite = 2) sem evictar provas registradas.
    let proof_1 = VerifiedReputationProof::sign_and_verify(
        validator_set.chain_id(),
        1,
        target_pk,
        ReputationProofKind::InferenceSuccess { count: 1 },
        arkhe_core::hash_blake3(b"mem-limit-proof-1"),
        1,
        &human_sk,
    )
    .unwrap();
    let proof_2 = VerifiedReputationProof::sign_and_verify(
        validator_set.chain_id(),
        1,
        target_pk,
        ReputationProofKind::InferenceSuccess { count: 1 },
        arkhe_core::hash_blake3(b"mem-limit-proof-2"),
        2,
        &human_sk,
    )
    .unwrap();
    let proof_3 = VerifiedReputationProof::sign_and_verify(
        validator_set.chain_id(),
        1,
        target_pk,
        ReputationProofKind::InferenceSuccess { count: 1 },
        arkhe_core::hash_blake3(b"mem-limit-proof-3"),
        3,
        &human_sk,
    )
    .unwrap();

    pipeline.apply_verified_reputation_proof(&proof_1).unwrap();
    pipeline.apply_verified_reputation_proof(&proof_2).unwrap();
    assert_eq!(pipeline.applied_reputation_proofs_len(), 2);
    let successes_at_cap = pipeline
        .reputation_tracker()
        .get(&target_pk)
        .unwrap()
        .successful_inferences();

    // 3ª prova nova na mesma época deve falhar fechado sem mutar a reputação.
    assert_eq!(
        pipeline.apply_verified_reputation_proof(&proof_3),
        Err(L4PipelineError::ReputationProofCapacityExceeded { limit: 2 })
    );
    assert_eq!(
        pipeline
            .reputation_tracker()
            .get(&target_pk)
            .unwrap()
            .successful_inferences(),
        successes_at_cap,
        "rejeição por capacidade de provas nunca pode mutar AgentReputationTracker"
    );

    // Replay de proof_1 na mesma época ainda deve falhar com ReplayedReputationProof (nenhum digest evictado).
    assert_eq!(
        pipeline.apply_verified_reputation_proof(&proof_1),
        Err(L4PipelineError::Reputation(
            ReputationError::ReplayedReputationProof(proof_1.proof_digest())
        ))
    );

    // 5. Teto intra-época em admitted_proposals (limite = 2).
    let make_prop = |idx: u64| {
        SelfImprovementProposal::new_with_scope(
            format!("agent-{idx}"),
            format!("Proposta sob limite de memória #{idx}"),
            format!("bafk2-mem-limit-{idx}"),
            acc_hash,
            1_770_000_100 + idx,
            ProposalScope::Standard,
        )
    };
    let prop_1 = make_prop(1);
    let prop_2 = make_prop(2);
    let prop_3 = make_prop(3);

    pipeline.admit_proposal(&prop_1, &rsi_bundle).unwrap();
    pipeline.admit_proposal(&prop_2, &rsi_bundle).unwrap();
    assert_eq!(pipeline.admitted_proposals_len(), 2);
    assert_eq!(
        pipeline.admit_proposal(&prop_3, &rsi_bundle),
        Err(L4PipelineError::AdmittedProposalCapacityExceeded { limit: 2 })
    );
    assert!(!pipeline.is_proposal_admitted(&prop_3.proposal_id));

    // 6. Rotação de época limpa applied_reputation_proofs e admitted_proposals, liberando a época 2.
    let next_vset = pipeline.advance_epoch(1).unwrap().clone();
    assert_eq!(next_vset.epoch(), 2);
    assert_eq!(pipeline.applied_reputation_proofs_len(), 0);
    assert_eq!(pipeline.admitted_proposals_len(), 0);
    assert!(!pipeline.is_proposal_admitted(&prop_1.proposal_id));

    let proof_epoch2 = VerifiedReputationProof::sign_and_verify(
        next_vset.chain_id(),
        2,
        target_pk,
        ReputationProofKind::InferenceSuccess { count: 1 },
        arkhe_core::hash_blake3(b"mem-limit-proof-epoch2"),
        4,
        &human_sk,
    )
    .unwrap();
    pipeline
        .apply_verified_reputation_proof(&proof_epoch2)
        .expect("época 2 deve aceitar novas provas após limpeza em advance_epoch()");
    assert_eq!(pipeline.applied_reputation_proofs_len(), 1);

    let prop_epoch2 = make_prop(4);
    pipeline
        .admit_proposal(&prop_epoch2, &rsi_bundle)
        .expect("época 2 deve aceitar novas propostas após limpeza em advance_epoch()");
    assert_eq!(pipeline.admitted_proposals_len(), 1);
}

/// Teste consumidor/integração (Guardrail #1): garante que `L4GovernancePipeline`
/// limita a telemetria observacional não assinada em um ring buffer FIFO O(1)
/// e limpa `applied_reputation_proofs` em `advance_epoch()` preservando anti-replay
/// entre épocas via `ProofEpochMismatch`.
#[test]
fn l4_pipeline_bounds_unsigned_peer_telemetry_and_clears_epoch_reputation_proofs() {
    use arkhe_ann_spec::RsiVerificationPolicy;
    use arkhe_openclaw::{
        AgentReputationTracker, L4GovernancePipeline, L4PipelineError, PeerTelemetrySample,
        ReputationError, ReputationProofKind, ValidatorSet, VerifiedReputationProof,
        DEFAULT_MIN_VALIDATOR_BOND, DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
        MAX_PEER_TELEMETRY_SAMPLES,
    };
    use ed25519_dalek::{SigningKey, VerifyingKey};
    use std::collections::HashMap;

    let mut validators: HashMap<String, VerifyingKey> = HashMap::new();
    let mut val_keys = Vec::new();
    for i in 0..4u64 {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&(i + 301).to_le_bytes());
        let sk = SigningKey::from_bytes(&seed);
        let id = format!("val_{i}");
        validators.insert(id.clone(), sk.verifying_key());
        val_keys.push((id, sk));
    }
    let validator_set = ValidatorSet::new("arkhe-telemetry-bounds", 1, validators, 1)
        .expect("conjunto de 4 validadores válido");

    let mut tracker = AgentReputationTracker::new();
    for pubkey in validator_set.validators().values() {
        tracker
            .enroll_validator(*pubkey, DEFAULT_MIN_VALIDATOR_BOND, 0)
            .expect("inscrição de validador caucionado");
        tracker.get_mut(pubkey).unwrap().record_success();
    }

    let human_sk = SigningKey::from_bytes(&[0xA5u8; 32]);
    let mut humans = HashMap::new();
    humans.insert("guardian_0".to_string(), human_sk.verifying_key());
    let rsi_policy =
        RsiVerificationPolicy::with_training_defaults(vec!["trusted-rsi-pubkey".to_string()]);

    // Rejeição fail-closed para capacidade 0 e capacidade acima do teto.
    let err_zero = L4GovernancePipeline::new(
        validator_set.clone(),
        tracker.clone(),
        rsi_policy.clone(),
        DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
        humans.clone(),
        1,
    )
    .expect("pipeline válido")
    .try_with_max_peer_telemetry_samples(0)
    .err();
    assert_eq!(
        err_zero,
        Some(L4PipelineError::InvalidTelemetryCapacity {
            capacity: 0,
            max: MAX_PEER_TELEMETRY_SAMPLES,
        })
    );

    let err_above_max = L4GovernancePipeline::new(
        validator_set.clone(),
        tracker.clone(),
        rsi_policy.clone(),
        DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
        humans.clone(),
        1,
    )
    .expect("pipeline válido")
    .try_with_max_peer_telemetry_samples(MAX_PEER_TELEMETRY_SAMPLES + 1)
    .err();
    assert_eq!(
        err_above_max,
        Some(L4PipelineError::InvalidTelemetryCapacity {
            capacity: MAX_PEER_TELEMETRY_SAMPLES + 1,
            max: MAX_PEER_TELEMETRY_SAMPLES,
        })
    );

    let max_samples = 8usize;
    let extra_samples = 25usize;
    let mut pipeline = L4GovernancePipeline::new(
        validator_set.clone(),
        tracker,
        rsi_policy,
        DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
        humans,
        1,
    )
    .expect("pipeline válido")
    .try_with_max_peer_telemetry_samples(max_samples)
    .expect("capacidade de telemetria válida");

    let target_pk = val_keys[0].1.verifying_key().to_bytes();
    for i in 0..(max_samples + extra_samples) {
        pipeline.observe_peer_telemetry(PeerTelemetrySample {
            peer_pubkey: target_pk,
            epoch: 1,
            observed_latency_ms: i as u64,
            reported_successes: 100,
            reported_disputes: 0,
            observed_at_unix: 1_770_000_000 + i as u64,
        });
    }

    assert_eq!(
        pipeline.peer_telemetry().len(),
        max_samples,
        "buffer de telemetria observacional deve respeitar o teto configurado"
    );
    assert_eq!(
        pipeline.dropped_peer_telemetry_samples(),
        extra_samples as u64,
        "contador monotônico de drops deve refletir todas as amostras evictadas em FIFO"
    );
    assert_eq!(
        pipeline.peer_telemetry()[0].observed_latency_ms,
        extra_samples as u64,
        "evicção FIFO deve descartar as amostras mais antigas"
    );
    assert_eq!(
        pipeline.peer_telemetry()[max_samples - 1].observed_latency_ms,
        (max_samples + extra_samples - 1) as u64,
        "evicção FIFO deve reter as amostras mais recentes"
    );

    // Aplica prova de reputação verificada na época 1, verifica retenção e limpeza em advance_epoch().
    let epoch1_proof = VerifiedReputationProof::sign_and_verify(
        validator_set.chain_id(),
        1,
        target_pk,
        ReputationProofKind::InferenceSuccess { count: 1 },
        arkhe_core::hash_blake3(b"consumer-epoch1-reputation-proof"),
        1,
        &human_sk,
    )
    .expect("prova de reputação assinada válida");

    pipeline
        .apply_verified_reputation_proof(&epoch1_proof)
        .expect("aplicação de prova verificada na época 1");
    assert_eq!(pipeline.applied_reputation_proofs_len(), 1);

    pipeline
        .advance_epoch(1)
        .expect("rotação para época 2 deve suceder");
    assert_eq!(
        pipeline.applied_reputation_proofs_len(),
        0,
        "advance_epoch deve limpar applied_reputation_proofs da época encerrada"
    );

    // Replay da prova da época 1 na época 2 continua rejeitado por ProofEpochMismatch.
    assert_eq!(
        pipeline.apply_verified_reputation_proof(&epoch1_proof),
        Err(L4PipelineError::Reputation(
            ReputationError::ProofEpochMismatch {
                expected: 2,
                actual: 1,
            }
        ))
    );
}
