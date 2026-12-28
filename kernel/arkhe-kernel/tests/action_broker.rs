#[path = "support/agi_test_gate.rs"]
mod agi_test_gate;

use arkhe_core::{
    evidence::{EvidenceEnvelope, EvidenceReader},
    work::*,
    worker::*,
    Digest32,
};
use arkhe_governance::{EvidenceKindRequirement, PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{broker::*, ContainmentGate};
use arkhe_verify_core::{
    action_proof::*,
    mmr::{profile::AKG_MMR_V2_PROFILE_DIGEST_HEX, Mmr},
};
use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey};
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};

struct Allow;
impl PolicyResolver for Allow {
    fn resolve(&self, _: &WorkIntent, _: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Allow
    }
    fn required_worker_evidence(
        &self,
        _: &WorkIntent,
        _: &PolicyBinding,
    ) -> Option<EvidenceKindRequirement> {
        Some(EvidenceKindRequirement {
            allowed_modules: vec!["test".into()],
            allowed_operations: vec![CognitiveOperation::Analyze],
        })
    }
}
struct Store(Option<EvidenceEnvelope>);
#[async_trait]
impl EvidenceReader for Store {
    async fn get(&self, hash: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
        Ok(self.0.as_ref().filter(|e| e.record_hash == hash).cloned())
    }
}
/// Reference journal for contract tests only, deliberately not exported.
type JournalEntries = HashMap<(String, Digest32), (Digest32, Option<Vec<u8>>)>;
#[derive(Default)]
struct Journal(JournalEntries);
impl DispatchJournal for Journal {
    fn reserve(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
    ) -> Result<Reservation, String> {
        let slot = (caller.into(), operation);
        if let Some((old, receipt)) = self.0.get(&slot) {
            if old != &binding {
                return Err("parameter conflict".into());
            }
            return Ok(match receipt {
                Some(r) => Reservation::Replay(r.clone()),
                None => Reservation::Uncertain,
            });
        }
        self.0.insert(slot, (binding, None));
        Ok(Reservation::Acquired)
    }
    fn complete(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        receipt: &[u8],
    ) -> Result<(), String> {
        let (old, cached) = self
            .0
            .get_mut(&(caller.into(), operation))
            .ok_or("missing reservation")?;
        if *old != binding || cached.is_some() {
            return Err("invalid transition".into());
        }
        *cached = Some(receipt.to_vec());
        Ok(())
    }
}
struct Executor {
    calls: Arc<AtomicUsize>,
    fail: bool,
}
impl CapabilityExecutor for Executor {
    fn execute(&mut self, _: &WorkIntent) -> Result<Vec<u8>, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            Err("uncertain upstream outcome".into())
        } else {
            Ok(b"receipt".to_vec())
        }
    }
}
fn fixture() -> (
    WorkIntent,
    WorkerExecutionRecord,
    PolicyBinding,
    Store,
    ActionProof,
    Trust,
) {
    let worker = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Analyze),
        module_id: "test".into(),
        module_version: "1".into(),
        input_digest: Digest32([1; 32]),
        output_digest: Digest32([2; 32]),
        evidence_refs: vec![],
        confidence_bps: None,
        uncertainty_note: None,
        execution_id: "test".into(),
        formal_invariant_proof: None,
    };
    let mut context = vec![
        ContextEntry {
            kind: ContextKind::SourceReport,
            hash: worker.input_digest,
        },
        ContextEntry {
            kind: ContextKind::AnalysisRecord,
            hash: worker.digest(),
        },
    ];
    context.extend(agi_test_gate::nominal_inv_arkhe_17_context());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let intent = WorkIntent {
        requested_by: "operator".into(),
        intent_type: WorkIntentType::ApproveExpense,
        target: Digest32([3; 32]),
        parameters_digest: worker.output_digest,
        context,
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"action-1"),
        claimed_created_at: now,
    };
    let policy = PolicyBinding {
        policy_id: "local".into(),
        version: 1,
        policy_digest: Digest32([4; 32]),
    };
    let mandate = Mandate {
        profile: PROFILE.into(),
        requested_by: intent.requested_by.clone(),
        intent_type: intent.intent_type.clone(),
        operation_id: intent.operation_id(),
        target: intent.target,
        policy_digest: policy.policy_digest,
        allowed_parameters: vec![intent.parameters_digest],
        issued_at: 10,
        expires_at: 100,
    };
    let key = SigningKey::from_bytes(&[11; 32]);
    let log = SigningKey::from_bytes(&[12; 32]);
    let payload = mandate_bytes(&mandate).unwrap();
    let mmr = Mmr::from_raw_leaves(std::slice::from_ref(&payload));
    let root = mmr.root();
    let inclusion_proof = mmr.generate_proof(0).unwrap();
    let checkpoint = Checkpoint {
        profile_digest: AKG_MMR_V2_PROFILE_DIGEST_HEX.into(),
        root,
        leaf_count: 1,
        issued_at: 20,
    };
    let proof = ActionProof {
        mandate,
        mandate_signature: key.sign(&payload).to_bytes().to_vec(),
        checkpoint_signature: log
            .sign(&checkpoint_bytes(&checkpoint).unwrap())
            .to_bytes()
            .to_vec(),
        checkpoint: checkpoint.clone(),
        leaf_index: 0,
        proof: inclusion_proof,
    };
    let trust = Trust {
        mandate_key: key.verifying_key(),
        log_key: log.verifying_key(),
        policy_digest: policy.policy_digest,
        checkpoint,
        now: 21,
        max_checkpoint_age: 30,
    };
    let store = Store(Some(EvidenceEnvelope {
        record_hash: worker.digest(),
        kind: "WorkerExecutionRecord".into(),
        subject: worker.input_digest,
        payload_digest: worker.digest(),
        policy_digest: None,
        causal_parents: vec![],
    }));
    (intent, worker, policy, store, proof, trust)
}

#[test]
fn mandate_rejects_tampering_in_every_signed_field_and_signature() {
    let (i, _, _, _, proof, trust) = fixture();
    assert!(verify(&proof, &i, &trust).is_ok());
    let mut variants = vec![];
    let mut p = proof.clone();
    p.mandate.requested_by = "other".into();
    variants.push(p);
    let mut p = proof.clone();
    p.mandate.intent_type = WorkIntentType::Publish;
    variants.push(p);
    let mut p = proof.clone();
    p.mandate.operation_id = Digest32::ZERO;
    variants.push(p);
    let mut p = proof.clone();
    p.mandate.target = Digest32::ZERO;
    variants.push(p);
    let mut p = proof.clone();
    p.mandate.policy_digest = Digest32::ZERO;
    variants.push(p);
    let mut p = proof.clone();
    p.mandate.allowed_parameters = vec![Digest32::ZERO];
    variants.push(p);
    let mut p = proof.clone();
    p.mandate.issued_at = 0;
    variants.push(p);
    let mut p = proof.clone();
    p.mandate.expires_at = 99;
    variants.push(p);
    let mut p = proof.clone();
    p.mandate.profile = "unknown".into();
    variants.push(p);
    let mut p = proof.clone();
    p.mandate_signature[0] ^= 1;
    variants.push(p);
    let mut p = proof.clone();
    p.checkpoint_signature[0] ^= 1;
    variants.push(p);
    let mut p = proof.clone();
    p.leaf_index = 1;
    variants.push(p);
    let mut p = proof.clone();
    p.checkpoint.leaf_count = 7;
    variants.push(p);
    for p in variants {
        assert!(verify(&p, &i, &trust).is_err());
    }
    let mut other = i.clone();
    other.request_identity = RequestIdentity::new(b"replay");
    assert!(verify(&proof, &other, &trust).is_err());
}

#[test]
fn checkpoint_is_independently_trusted_and_strictly_before_dispatch() {
    let (i, _, _, _, p, mut t) = fixture();
    for now in [-1, 20, 100, i64::MAX] {
        t.now = now;
        assert!(verify(&p, &i, &t).is_err());
    }
    t.now = 21;
    t.checkpoint.root[0] ^= 1;
    assert!(verify(&p, &i, &t).is_err());
    let (_, _, _, _, _, mut t) = fixture();
    t.mandate_key = SigningKey::from_bytes(&[99; 32]).verifying_key();
    assert!(verify(&p, &i, &t).is_err());
}

#[tokio::test]
async fn broker_requires_admission_and_never_redispatches_success_or_uncertainty() {
    for fail in [false, true] {
        let (i, w, policy, mut store, proof, trust) = fixture();
        let calls = Arc::new(AtomicUsize::new(0));
        let mut broker = CapabilityBroker::new(
            agi_test_gate::with_nominal_test_boundaries(ContainmentGate::with_capability_gate(
                Allow,
                arkhe_gate::Gate {
                    capabilities: vec![arkhe_kernel::capability_for_intent(&i, &policy, u64::MAX)],
                },
                arkhe_kernel::kill_switch_model::EStopState::Nominal,
            )),
            Journal::default(),
            Executor {
                calls: calls.clone(),
                fail,
            },
        )
        .with_agi_metrics(agi_test_gate::valid_agi_metrics())
        .with_constitutional_attestation(
            agi_test_gate::sign_nominal_constitutional_attestation(&i, &w, &policy),
        );
        let admitted = store.0.take();
        assert!(broker
            .execute(&i, &w, &policy, &store, &proof, &trust)
            .await
            .is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        store.0 = admitted;
        assert_eq!(
            broker
                .execute(&i, &w, &policy, &store, &proof, &trust)
                .await
                .is_err(),
            fail
        );
        assert_eq!(
            broker
                .execute(&i, &w, &policy, &store, &proof, &trust)
                .await
                .is_err(),
            fail
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let mut halted_broker = CapabilityBroker::new(
            ContainmentGate::new_halted(Allow),
            Journal::default(),
            Executor {
                calls: calls.clone(),
                fail,
            },
        );
        assert!(halted_broker
            .execute(&i, &w, &policy, &store, &proof, &trust)
            .await
            .is_err());
    }
}

type JournalSlotValue = (Digest32, u64, String, Option<Vec<u8>>);

/// Reference journal with fencing and reconciliation support for contract tests.
#[derive(Default)]
struct FencedJournal {
    slots: HashMap<(String, Digest32), JournalSlotValue>,
    manual_escalations: Vec<(String, Digest32, String)>,
}

impl DispatchJournal for FencedJournal {
    fn reserve(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
    ) -> Result<Reservation, String> {
        let slot = (caller.into(), operation);
        if let Some((old, _, status, receipt)) = self.slots.get(&slot) {
            if old != &binding {
                return Err("parameter conflict".into());
            }
            return Ok(match (status.as_str(), receipt) {
                ("COMPLETED", Some(r)) => Reservation::Replay(r.clone()),
                _ => Reservation::Uncertain,
            });
        }
        self.slots
            .insert(slot, (binding, 1, "UNCERTAIN".into(), None));
        Ok(Reservation::Acquired)
    }

    fn complete(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        receipt: &[u8],
    ) -> Result<(), String> {
        let (old, _, status, cached) = self
            .slots
            .get_mut(&(caller.into(), operation))
            .ok_or("missing reservation")?;
        if *old != binding || status != "UNCERTAIN" || cached.is_some() {
            return Err("invalid transition".into());
        }
        *status = "COMPLETED".into();
        *cached = Some(receipt.to_vec());
        Ok(())
    }

    fn complete_reconciled(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        expected_fence: u64,
        receipt: &[u8],
    ) -> Result<(), String> {
        let (old, fence, status, cached) = self
            .slots
            .get_mut(&(caller.into(), operation))
            .ok_or("missing reservation")?;
        if *old != binding || *fence != expected_fence || status != "UNCERTAIN" {
            return Err("stale fence or invalid reconciliation state".into());
        }
        *fence += 1;
        *status = "COMPLETED".into();
        *cached = Some(receipt.to_vec());
        Ok(())
    }

    fn escalate_manual_reconciliation(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        expected_fence: u64,
        reason: &str,
    ) -> Result<(), String> {
        let (old, fence, status, _) = self
            .slots
            .get_mut(&(caller.into(), operation))
            .ok_or("missing reservation")?;
        if *old != binding || *fence != expected_fence || status != "UNCERTAIN" {
            return Err("stale fence or invalid escalation state".into());
        }
        *fence += 1;
        *status = "RECONCILIATION_REQUIRED".into();
        self.manual_escalations
            .push((caller.into(), operation, reason.into()));
        Ok(())
    }
}

struct ProbingExecutor {
    execute_calls: Arc<AtomicUsize>,
    probe_calls: Arc<AtomicUsize>,
    probe_outcome: Option<Result<UpstreamStatus, String>>,
}

impl CapabilityExecutor for ProbingExecutor {
    fn execute(&mut self, _: &WorkIntent) -> Result<Vec<u8>, String> {
        self.execute_calls.fetch_add(1, Ordering::SeqCst);
        Err("simulated crash after reservation".into())
    }

    fn probe_status(
        &mut self,
        _caller: &str,
        _operation_id: Digest32,
        _binding: Digest32,
    ) -> Option<Result<UpstreamStatus, String>> {
        self.probe_calls.fetch_add(1, Ordering::SeqCst);
        self.probe_outcome.clone()
    }
}

#[tokio::test]
async fn signed_policy_dispatch_and_bounded_reconciliation() {
    use arkhe_governance::policy_bundle::{sign_policy_bundle, PolicyPayload, TrustStore};
    use arkhe_kernel::active_policy::{SignedPolicyResolver, ACTIVE_POLICY_SCHEMA};

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let policy_signer = SigningKey::from_bytes(&[77u8; 32]);
    let mut trust_store = TrustStore::new();
    trust_store
        .insert_signing("policy-key-1", &policy_signer)
        .unwrap();
    let bundle = sign_policy_bundle(
        PolicyPayload {
            policy_id: "signed-prod".into(),
            statements: serde_json::json!({
                "schema": ACTIVE_POLICY_SCHEMA,
                "allowed_intents": ["ApproveExpense"],
                "allowed_worker_modules": ["test"],
                "allowed_worker_operations": ["Analyze"]
            }),
        },
        1,
        1,
        "arkhe-governance",
        "policy-key-1",
        now - 60,
        now + 3600,
        &policy_signer,
    );
    let (resolver, policy) =
        SignedPolicyResolver::from_bundle(bundle, trust_store, 1, now).unwrap();

    // Build intent, worker, and action proof bound to the signed policy digest.
    let (intent, worker, _, store, mut proof, mut trust) = fixture();
    let key = SigningKey::from_bytes(&[11; 32]);
    let log = SigningKey::from_bytes(&[12; 32]);
    proof.mandate.policy_digest = policy.policy_digest;
    let payload = mandate_bytes(&proof.mandate).unwrap();
    let mmr = Mmr::from_raw_leaves(std::slice::from_ref(&payload));
    let root = mmr.root();
    let inclusion_proof = mmr.generate_proof(0).unwrap();
    let checkpoint = Checkpoint {
        profile_digest: AKG_MMR_V2_PROFILE_DIGEST_HEX.into(),
        root,
        leaf_count: 1,
        issued_at: 20,
    };
    proof.mandate_signature = key.sign(&payload).to_bytes().to_vec();
    proof.checkpoint_signature = log
        .sign(&checkpoint_bytes(&checkpoint).unwrap())
        .to_bytes()
        .to_vec();
    proof.checkpoint = checkpoint.clone();
    proof.proof = inclusion_proof;
    trust.policy_digest = policy.policy_digest;
    trust.checkpoint = checkpoint;

    let mandate_digest = verify(&proof, &intent, &trust).unwrap();
    let mut bytes = intent.parameters_digest.0.to_vec();
    bytes.extend_from_slice(&mandate_digest.0);
    bytes.extend_from_slice(&policy.policy_digest.0);
    let binding = Digest32::blake3(b"AKG:BROKER:DISPATCH:v1\0", &bytes);

    // 1. Crash after reservation leaves UNCERTAIN, blocks blind retry, then resolves via probe.
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let probe_calls = Arc::new(AtomicUsize::new(0));
    let mut broker = CapabilityBroker::new(
        agi_test_gate::with_nominal_test_boundaries(ContainmentGate::with_capability_gate(
            resolver.clone(),
            arkhe_gate::Gate {
                capabilities: vec![arkhe_kernel::capability_for_intent(
                    &intent,
                    &policy,
                    u64::MAX,
                )],
            },
            arkhe_kernel::kill_switch_model::EStopState::Nominal,
        )),
        FencedJournal::default(),
        ProbingExecutor {
            execute_calls: exec_calls.clone(),
            probe_calls: probe_calls.clone(),
            probe_outcome: Some(Ok(UpstreamStatus::Completed(b"probed-receipt".to_vec()))),
        },
    )
    .with_agi_metrics(agi_test_gate::valid_agi_metrics())
    .with_constitutional_attestation(agi_test_gate::sign_nominal_constitutional_attestation(
        &intent, &worker, &policy,
    ));
    assert!(broker
        .execute(&intent, &worker, &policy, &store, &proof, &trust)
        .await
        .is_err());
    // Blind retry is blocked; execute is not called a second time.
    assert!(broker
        .execute(&intent, &worker, &policy, &store, &proof, &trust)
        .await
        .is_err());
    assert_eq!(exec_calls.load(Ordering::SeqCst), 1);

    let outcome = broker
        .reconcile_uncertain(&intent.requested_by, intent.operation_id(), binding, 1, 3)
        .unwrap();
    assert_eq!(
        outcome,
        ReconciliationOutcome::Completed(b"probed-receipt".to_vec())
    );
    assert_eq!(probe_calls.load(Ordering::SeqCst), 1);
    // Subsequent replay returns the reconciled receipt without calling execute again.
    let replayed = broker
        .execute(&intent, &worker, &policy, &store, &proof, &trust)
        .await
        .unwrap();
    assert_eq!(replayed, b"probed-receipt");
    assert_eq!(exec_calls.load(Ordering::SeqCst), 1);

    // 2. Indeterminate probe exhausts bound and escalates to manual_reconciliation_requests.
    let exec_calls2 = Arc::new(AtomicUsize::new(0));
    let probe_calls2 = Arc::new(AtomicUsize::new(0));
    let mut broker2 = CapabilityBroker::new(
        agi_test_gate::with_nominal_test_boundaries(ContainmentGate::with_capability_gate(
            resolver,
            arkhe_gate::Gate {
                capabilities: vec![arkhe_kernel::capability_for_intent(
                    &intent,
                    &policy,
                    u64::MAX,
                )],
            },
            arkhe_kernel::kill_switch_model::EStopState::Nominal,
        )),
        FencedJournal::default(),
        ProbingExecutor {
            execute_calls: exec_calls2.clone(),
            probe_calls: probe_calls2.clone(),
            probe_outcome: Some(Ok(UpstreamStatus::Indeterminate("upstream timeout".into()))),
        },
    )
    .with_agi_metrics(agi_test_gate::valid_agi_metrics())
    .with_constitutional_attestation(agi_test_gate::sign_nominal_constitutional_attestation(
        &intent, &worker, &policy,
    ));
    assert!(broker2
        .execute(&intent, &worker, &policy, &store, &proof, &trust)
        .await
        .is_err());
    let escalated = broker2
        .reconcile_uncertain(&intent.requested_by, intent.operation_id(), binding, 1, 2)
        .unwrap();
    assert_eq!(
        escalated,
        ReconciliationOutcome::EscalatedToManual {
            reason: "upstream timeout".into()
        }
    );
    assert_eq!(probe_calls2.load(Ordering::SeqCst), 2);
    assert_eq!(exec_calls2.load(Ordering::SeqCst), 1);
    assert_eq!(broker2.journal().manual_escalations.len(), 1);
}
