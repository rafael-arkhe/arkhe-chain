use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope, EvidenceReader},
    Digest32,
};
use arkhe_memory::{verify_episode_bundle, Episode, EpisodicMemory};
use arkhe_wormgraph::WormGraph;
use async_trait::async_trait;
use std::sync::Arc;

fn admitted_envelope(tag: u8) -> EvidenceEnvelope {
    WormGraph::build_canonical_envelope(
        "work-authorization",
        Digest32([tag.wrapping_add(1); 32]),
        Digest32([tag.wrapping_add(2); 32]),
        Some(Digest32([tag.wrapping_add(3); 32])),
        vec![],
    )
}

struct FailingReader;

#[async_trait]
impl EvidenceReader for FailingReader {
    async fn get(&self, _record_hash: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
        Err("storage unavailable".into())
    }
}

#[tokio::test]
async fn rejects_unreadable_zero_or_failing_evidence_ref() {
    let graph = Arc::new(WormGraph::new());
    let memory = EpisodicMemory::new(graph);

    let err_zero = memory
        .append_verified(Digest32([1; 32]), Digest32([2; 32]), Digest32::ZERO)
        .await
        .unwrap_err();
    assert!(err_zero.contains("zero"));

    let err_missing = memory
        .append_verified(Digest32([1; 32]), Digest32([2; 32]), Digest32([9; 32]))
        .await
        .unwrap_err();
    assert!(err_missing.contains("not readable"));

    let broken = EpisodicMemory::new(Arc::new(FailingReader));
    let err_io = broken
        .append_verified(Digest32([1; 32]), Digest32([2; 32]), Digest32([9; 32]))
        .await
        .unwrap_err();
    assert_eq!(err_io, "storage unavailable");
}

#[tokio::test]
async fn append_retrieve_idempotent_and_offline_mmr_proof_verification() {
    let graph = Arc::new(WormGraph::new());
    let env1 = admitted_envelope(10);
    let env2 = admitted_envelope(20);
    let env3 = admitted_envelope(30);
    graph.append_verified(env1.clone()).await.unwrap();
    graph.append_verified(env2.clone()).await.unwrap();
    graph.append_verified(env3.clone()).await.unwrap();

    let memory = EpisodicMemory::new(graph);
    let ep1 = memory
        .append_verified(Digest32([1; 32]), Digest32([2; 32]), env1.record_hash)
        .await
        .unwrap();
    // Exact replay preserves order and leaf count without duplicating the log entry.
    let ep1_replay = memory
        .append_verified(Digest32([1; 32]), Digest32([2; 32]), env1.record_hash)
        .await
        .unwrap();
    assert_eq!(ep1, ep1_replay);

    let ep2 = memory
        .append_verified(Digest32([3; 32]), Digest32([4; 32]), env2.record_hash)
        .await
        .unwrap();
    let ep3 = memory
        .append_verified(Digest32([5; 32]), Digest32([6; 32]), env3.record_hash)
        .await
        .unwrap();

    assert_eq!(memory.retrieve(ep1.episode_hash).await, Some(ep1.clone()));
    assert_eq!(memory.retrieve(ep2.episode_hash).await, Some(ep2.clone()));
    assert_eq!(memory.retrieve(ep3.episode_hash).await, Some(ep3.clone()));
    assert!(memory.retrieve(Digest32([99; 32])).await.is_none());

    let bundle2 = memory.prove_episode(ep2.episode_hash).await.unwrap();
    assert_eq!(bundle2.leaf_count, 3);
    assert_eq!(bundle2.leaf_index, 1);
    verify_episode_bundle(&bundle2, &bundle2.mmr_root).unwrap();

    // Tampered content_digest fails binding check.
    let mut bad_content = bundle2.clone();
    bad_content.episode.content_digest = Digest32([0xaa; 32]);
    assert!(verify_episode_bundle(&bad_content, &bundle2.mmr_root).is_err());

    // Tampered episode_hash + recomputed struct still fails MMR inclusion against pinned root.
    let mut swapped = bundle2.clone();
    swapped.episode.content_digest = Digest32([0xbb; 32]);
    swapped.episode.episode_hash = Episode::compute_hash(
        swapped.episode.content_digest,
        swapped.episode.trajectory_root,
        swapped.episode.evidence_ref,
    );
    assert!(verify_episode_bundle(&swapped, &bundle2.mmr_root).is_err());

    // Zero root and untrusted root fail closed.
    assert!(verify_episode_bundle(&bundle2, &[0u8; 32]).is_err());
    assert!(verify_episode_bundle(&bundle2, &[0xff; 32]).is_err());
}

#[test]
fn test_belief_state_snapshot_rejects_unprovenanced_fact_and_respects_retraction() {
    use arkhe_core::{WorkloadAttestationKind, WorkloadIdentity};
    use arkhe_memory::{
        verify_belief_state_snapshot_json, BeliefKind, BeliefRecord, BeliefStateError,
        BeliefStateStore, MemoryBeliefStateStore, BELIEF_STATE_SCHEMA_VERSION,
    };
    use arkhe_wormgraph::akg_mmr::MmrWormGraph;

    let workload = WorkloadIdentity {
        workload_id: "spiffe://arkhe.local/ns/memory/sa/belief-f2".into(),
        binary_digest: Digest32::blake3(b"TEST:BIN", b"arkhe-memory-f2"),
        model_digest: None,
        attestation_kind: WorkloadAttestationKind::Zkml,
        attestation_quote_digest: Digest32::blake3(b"TEST:QUOTE", b"quote-f2"),
    };

    let mut wormgraph = MmrWormGraph::new();
    let leaf_0 = wormgraph
        .append(workload.clone(), b"fact-alpha-evidence".to_vec(), 1_000)
        .expect("append leaf 0");
    let leaf_1 = wormgraph
        .append(workload.clone(), b"fact-beta-evidence".to_vec(), 1_100)
        .expect("append leaf 1");
    let root_before = wormgraph.root();

    let mut store = MemoryBeliefStateStore::new();
    store.set_mmr_root(root_before);

    // 1. VERIFIED_FACT sem provenance_refs falha fechado.
    let unprovenanced_err = store
        .assert_belief(BeliefRecord {
            belief_id: "fact-sem-proveniencia".into(),
            kind: BeliefKind::VerifiedFact,
            content_digest: "a".repeat(64),
            provenance_refs: vec![],
            epistemic_uncertainty_bps: 100,
            aleatoric_uncertainty_bps: 50,
            supersedes_belief_id: None,
            tombstone_ref: None,
            revision_epoch: 0,
        })
        .unwrap_err();
    assert_eq!(
        unprovenanced_err,
        BeliefStateError::UnprovenancedVerifiedFact("fact-sem-proveniencia".into())
    );

    // 2. Incerteza fora de 0..=10_000 bps falha fechado.
    let bad_bps_err = store
        .assert_belief(BeliefRecord {
            belief_id: "obs-bad-bps".into(),
            kind: BeliefKind::Observation,
            content_digest: "b".repeat(64),
            provenance_refs: vec![hex::encode(leaf_0)],
            epistemic_uncertainty_bps: 10_001,
            aleatoric_uncertainty_bps: 0,
            supersedes_belief_id: None,
            tombstone_ref: None,
            revision_epoch: 0,
        })
        .unwrap_err();
    assert_eq!(
        bad_bps_err,
        BeliefStateError::InvalidUncertaintyBps {
            field: "epistemic_uncertainty_bps",
            value: 10_001,
        }
    );

    // 3. Registra fatos válidos + hipótese + unknown, impede sobrescrita silenciosa e registra conflito.
    store
        .assert_belief(BeliefRecord {
            belief_id: "fact-alpha".into(),
            kind: BeliefKind::VerifiedFact,
            content_digest: "1".repeat(64),
            provenance_refs: vec![hex::encode(leaf_0)],
            epistemic_uncertainty_bps: 100,
            aleatoric_uncertainty_bps: 50,
            supersedes_belief_id: None,
            tombstone_ref: None,
            revision_epoch: 0,
        })
        .expect("assert fact-alpha");
    store
        .assert_belief(BeliefRecord {
            belief_id: "fact-beta".into(),
            kind: BeliefKind::VerifiedFact,
            content_digest: "2".repeat(64),
            provenance_refs: vec![hex::encode(leaf_1)],
            epistemic_uncertainty_bps: 150,
            aleatoric_uncertainty_bps: 75,
            supersedes_belief_id: None,
            tombstone_ref: None,
            revision_epoch: 0,
        })
        .expect("assert fact-beta");
    store
        .assert_belief(BeliefRecord {
            belief_id: "hyp-conflict".into(),
            kind: BeliefKind::Hypothesis,
            content_digest: "3".repeat(64),
            provenance_refs: vec![],
            epistemic_uncertainty_bps: 6_500,
            aleatoric_uncertainty_bps: 2_000,
            supersedes_belief_id: None,
            tombstone_ref: None,
            revision_epoch: 0,
        })
        .expect("assert hyp-conflict");
    store
        .assert_belief(BeliefRecord {
            belief_id: "unk-gap".into(),
            kind: BeliefKind::Unknown,
            content_digest: "4".repeat(64),
            provenance_refs: vec![],
            epistemic_uncertainty_bps: 10_000,
            aleatoric_uncertainty_bps: 10_000,
            supersedes_belief_id: None,
            tombstone_ref: None,
            revision_epoch: 0,
        })
        .expect("assert unk-gap");

    let overwrite_err = store
        .assert_belief(BeliefRecord {
            belief_id: "fact-alpha".into(),
            kind: BeliefKind::VerifiedFact,
            content_digest: "f".repeat(64),
            provenance_refs: vec![hex::encode(leaf_0)],
            epistemic_uncertainty_bps: 10,
            aleatoric_uncertainty_bps: 10,
            supersedes_belief_id: None,
            tombstone_ref: None,
            revision_epoch: 0,
        })
        .unwrap_err();
    assert_eq!(
        overwrite_err,
        BeliefStateError::SilentOverwriteForbidden("fact-alpha".into())
    );

    let conflict = store
        .record_conflict(
            "hyp-conflict",
            "fact-alpha",
            "hipótese conflita com evidência ancorada",
        )
        .expect("record conflict");
    assert_eq!(conflict.belief_id, "hyp-conflict");
    assert_eq!(conflict.conflicting_belief_id, "fact-alpha");

    // 4. Retração via MmrWormGraph::append_retraction preserva folhas históricas e integridade MMR.
    let (retracted, retraction_event) = store
        .retract_belief_with_wormgraph(
            "fact-beta",
            &mut wormgraph,
            workload,
            leaf_1,
            "evidência revogada por auditoria",
            2_000,
        )
        .expect("retract fact-beta");
    assert!(retracted.is_tombstoned());
    assert_eq!(
        retracted.tombstone_ref.as_deref(),
        Some(hex::encode(retraction_event.record_hash).as_str())
    );
    assert!(!retracted.is_admissible_verified_fact_premise());
    assert_eq!(wormgraph.len(), 3);
    assert!(wormgraph.is_retracted(&leaf_1));
    assert!(!wormgraph.is_retracted(&leaf_0));
    wormgraph
        .verify_chain()
        .expect("cadeia e provas MMR devem permanecer íntegras após retração");

    // 5. Snapshot canônico `arkhe.belief-state.v1` verificável via `arkhe-verify-core`.
    let snap = store.snapshot();
    assert_eq!(snap.schema_version, BELIEF_STATE_SCHEMA_VERSION);
    assert_eq!(
        snap.mmr_root.as_deref(),
        Some(hex::encode(wormgraph.root()).as_str())
    );
    assert!(snap.is_admissible_fact_premise("fact-alpha"));
    assert!(!snap.is_admissible_fact_premise("fact-beta"));
    assert!(!snap.is_admissible_fact_premise("hyp-conflict"));
    assert!(!snap.is_admissible_fact_premise("unk-gap"));
    assert_eq!(snap.verified_facts().len(), 1);
    assert_eq!(snap.verified_facts()[0].belief_id, "fact-alpha");

    let canonical_json = snap.to_canonical_json().expect("canonical json");
    let verified = verify_belief_state_snapshot_json(&canonical_json)
        .expect("arkhe-verify-core deve validar snapshot canônico");
    assert_eq!(verified, snap);

    // Adulteração do JSON falha fechado na verificação de integridade.
    let tampered_json = canonical_json.replace("fact-alpha", "fact-adulterado");
    assert!(verify_belief_state_snapshot_json(&tampered_json).is_err());
}

#[tokio::test]
async fn episode_proof_bundle_rejects_unknown_fields() {
    use arkhe_memory::EpisodeProofBundle;

    let graph = Arc::new(WormGraph::new());
    let env = admitted_envelope(42);
    graph.append_verified(env.clone()).await.unwrap();

    let memory = EpisodicMemory::new(graph);
    let ep = memory
        .append_verified(Digest32([7; 32]), Digest32([8; 32]), env.record_hash)
        .await
        .unwrap();
    let bundle = memory.prove_episode(ep.episode_hash).await.unwrap();

    // Round-trip válido sem campos extras.
    let ep_value = serde_json::to_value(&ep).unwrap();
    let decoded_ep: Episode = serde_json::from_value(ep_value.clone()).unwrap();
    assert_eq!(decoded_ep, ep);

    let bundle_value = serde_json::to_value(&bundle).unwrap();
    let decoded_bundle: EpisodeProofBundle = serde_json::from_value(bundle_value.clone()).unwrap();
    assert_eq!(decoded_bundle, bundle);

    // Campo desconhecido em Episode deve ser rejeitado fail-closed.
    let mut bad_ep = ep_value;
    bad_ep
        .as_object_mut()
        .unwrap()
        .insert("extra_field".into(), serde_json::json!(123));
    assert!(
        serde_json::from_value::<Episode>(bad_ep).is_err(),
        "Episode deve rejeitar campo desconhecido"
    );

    // Campo desconhecido na raiz de EpisodeProofBundle deve ser rejeitado fail-closed.
    let mut bad_bundle_root = bundle_value.clone();
    bad_bundle_root
        .as_object_mut()
        .unwrap()
        .insert("unexpected_root_field".into(), serde_json::json!("forged"));
    assert!(
        serde_json::from_value::<EpisodeProofBundle>(bad_bundle_root).is_err(),
        "EpisodeProofBundle deve rejeitar campo desconhecido na raiz"
    );

    // Campo desconhecido no Episode aninhado dentro de EpisodeProofBundle deve ser rejeitado.
    let mut bad_bundle_nested = bundle_value;
    bad_bundle_nested["episode"]
        .as_object_mut()
        .unwrap()
        .insert("unexpected_nested_field".into(), serde_json::json!(true));
    assert!(
        serde_json::from_value::<EpisodeProofBundle>(bad_bundle_nested).is_err(),
        "EpisodeProofBundle deve rejeitar campo desconhecido no Episode aninhado"
    );
}
