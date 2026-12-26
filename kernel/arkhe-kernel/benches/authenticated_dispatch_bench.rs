//! Benchmark comparativo entre despacho autenticado síncrono (baseline) e worker assíncrono.
//!
//! Executar com:
//! `cargo bench --locked -p arkhe-kernel --features sqlite-broker --bench authenticated_dispatch_bench`

#[path = "../tests/support/agi_test_gate.rs"]
mod agi_test_gate;
#[path = "../tests/support/safety_test_client.rs"]
mod safety_test_client;

use agi_test_gate::nominal_constitutional_signals;
use arkhe_core::{
    evidence::{EvidenceEnvelope, EvidenceReader},
    work::*,
    worker::*,
    Digest32,
};
use arkhe_governance::{authenticated::AuthenticatedResolver, *};
use arkhe_kernel::{
    authenticated_transport::AuthenticatedEvidence, broker::*, broker_sqlite::*, ContainmentGate,
};
use arkhe_verify_core::{
    action_proof::*,
    mmr::{profile::AKG_MMR_V2_PROFILE_DIGEST_HEX, Mmr},
    policy::{self, Action, Context, Intent, Request, SignedIntent, WorkerRecord},
};
use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey};
use safety_test_client::NominalTestSafetyClient;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Instant,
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

struct Store(EvidenceEnvelope);
#[async_trait]
impl EvidenceReader for Store {
    async fn get(&self, h: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
        Ok((self.0.record_hash == h).then(|| self.0.clone()))
    }
}

struct Fixture {
    intent: WorkIntent,
    worker: WorkerExecutionRecord,
    policy: PolicyBinding,
    store: Store,
    request: Vec<u8>,
    proof: ActionProof,
    trust: Trust,
    ctx: Context,
}

fn fixture_at_with_nonce(target: u8, now: i64, nonce: &[u8]) -> Fixture {
    let pkey = SigningKey::from_bytes(&[7; 32]);
    let wkey = SigningKey::from_bytes(&[8; 32]);
    let rules = policy::Policy {
        policy_id: "legacy-auth-v1".into(),
        max_amount_cents: 100_000,
        allowed: BTreeSet::from([("test".into(), "1".into())]),
    };
    let ctx = Context {
        policy: rules,
        audience: "legacy-host".into(),
        now,
        principal_keys: BTreeMap::from([("operator".into(), pkey.verifying_key().to_bytes())]),
        worker_keys: BTreeMap::from([("worker".into(), wkey.verifying_key().to_bytes())]),
    };
    let policy = PolicyBinding {
        policy_id: "legacy-auth-v1".into(),
        version: 1,
        policy_digest: Digest32(ctx.policy.digest()),
    };
    let mut intent = WorkIntent {
        requested_by: "operator".into(),
        intent_type: WorkIntentType::ApproveExpense,
        target: Digest32([target; 32]),
        parameters_digest: Digest32::ZERO,
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity::new(nonce),
        claimed_created_at: now,
    };
    let action = Action {
        operation_id: intent.operation_id().to_hex(),
        amount_cents: 42,
        module_id: "test".into(),
        module_version: "1".into(),
        payload: br#"{"payee":"vendor-a"}"#.to_vec(),
    };
    intent.parameters_digest = policy::legacy_parameters_digest(&action);
    let worker = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Analyze),
        module_id: "test".into(),
        module_version: "1".into(),
        input_digest: Digest32([1; 32]),
        output_digest: intent.parameters_digest,
        evidence_refs: vec![],
        confidence_bps: None,
        uncertainty_note: None,
        execution_id: "legacy-1".into(),
        formal_invariant_proof: None,
    };
    intent.context = vec![
        ContextEntry {
            kind: ContextKind::SourceReport,
            hash: worker.input_digest,
        },
        ContextEntry {
            kind: ContextKind::AnalysisRecord,
            hash: worker.digest(),
        },
    ];
    intent.context.extend(nominal_constitutional_signals());
    let signed = Intent {
        principal_id: "operator".into(),
        audience: ctx.audience.clone(),
        policy_digest: ctx.policy.digest(),
        not_before: now - 5,
        expires_at: now + 3600,
        action: action.clone(),
    };
    let mut record = WorkerRecord {
        worker_id: "worker".into(),
        action: action.clone(),
        intent_digest: signed.digest(),
        signature: vec![],
    };
    record.signature = wkey.sign(&record.signed_message()).to_bytes().to_vec();
    let request = Request {
        action,
        parameters_digest: signed.digest(),
        record_hash: record.digest(),
        worker_record: record,
        signed_intent: SignedIntent {
            signature: pkey.sign(&signed.signed_message()).to_bytes().to_vec(),
            intent: signed,
        },
    };
    let m = Mandate {
        profile: PROFILE.into(),
        requested_by: intent.requested_by.clone(),
        intent_type: intent.intent_type.clone(),
        operation_id: intent.operation_id(),
        target: intent.target,
        policy_digest: policy.policy_digest,
        allowed_parameters: vec![intent.parameters_digest],
        issued_at: now - 3,
        expires_at: now + 3600,
    };
    let key = SigningKey::from_bytes(&[11; 32]);
    let log = SigningKey::from_bytes(&[12; 32]);
    let payload = mandate_bytes(&m).unwrap();
    let mmr = Mmr::from_raw_leaves(std::slice::from_ref(&payload));
    let root = mmr.root();
    let inclusion_proof = mmr.generate_proof(0).unwrap();
    let c = Checkpoint {
        profile_digest: AKG_MMR_V2_PROFILE_DIGEST_HEX.into(),
        root,
        leaf_count: 1,
        issued_at: now - 1,
    };
    let proof = ActionProof {
        mandate: m,
        mandate_signature: key.sign(&payload).to_bytes().to_vec(),
        checkpoint_signature: log.sign(&checkpoint_bytes(&c).unwrap()).to_bytes().to_vec(),
        checkpoint: c.clone(),
        leaf_index: 0,
        proof: inclusion_proof,
    };
    let trust = Trust {
        mandate_key: key.verifying_key(),
        log_key: log.verifying_key(),
        policy_digest: policy.policy_digest,
        checkpoint: c,
        now,
        max_checkpoint_age: 100,
    };
    let store = Store(EvidenceEnvelope {
        record_hash: worker.digest(),
        kind: "WorkerExecutionRecord".into(),
        subject: worker.input_digest,
        payload_digest: worker.digest(),
        policy_digest: None,
        causal_parents: vec![],
    });
    Fixture {
        intent,
        worker,
        policy,
        store,
        request: serde_json::to_vec(&request).unwrap(),
        proof,
        trust,
        ctx,
    }
}

struct Effect {
    calls: Arc<AtomicUsize>,
}

impl CapabilityExecutor for Effect {
    fn execute(&mut self, _: &WorkIntent) -> Result<Vec<u8>, String> {
        panic!("broker autenticado nunca deve usar o caminho legado de executor")
    }
    fn execute_authenticated(&mut self, i: &WorkIntent, a: &Action) -> Result<Vec<u8>, String> {
        assert_eq!(i.parameters_digest, policy::legacy_parameters_digest(a));
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(b"receipt".to_vec())
    }
}

fn db() -> PathBuf {
    std::env::temp_dir().join(format!("arkhe-auth-bench-{}.sqlite", uuid::Uuid::new_v4()))
}

fn attestation_signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0x74u8; 32])
}

fn sign_test_attestation(f: &Fixture) -> arkhe_kernel::SignedConstitutionalAttestation {
    let mut invariant_outcomes = BTreeMap::new();
    for inv in arkhe_core::invariants::ArkheInvariant::ALL {
        invariant_outcomes.insert(inv, arkhe_core::invariants::VerificationOutcome::Pass);
    }
    let payload = arkhe_kernel::ConstitutionalAttestationPayload {
        version: arkhe_kernel::attestation::CONSTITUTIONAL_ATTESTATION_VERSION,
        intent_digest: f.intent.digest(),
        operation_id: f.intent.operation_id(),
        request_identity: f.intent.request_identity.0,
        worker_digest: f.worker.digest(),
        policy_digest: f.policy.policy_digest,
        signals: arkhe_core::enforcement::ConstitutionalSignals {
            authority_origin: arkhe_core::enforcement::AuthorityOrigin::DeterministicKernel,
            discrete_outcomes_only: true,
            epistemic_class: arkhe_core::enforcement::EpistemicClass::VerifiedProof,
            canonical_hashing_valid: true,
            replay_detected: false,
            worker_self_check_passed: true,
            package_hash_verified: true,
            evidence_expired: false,
            epistemic_verified: true,
            substitutes_economic_bond_for_proof: false,
            treats_epistemic_proof_as_economic_security: false,
            validity_depends_on_compensation: false,
            auto_grants_economic_entitlement: false,
            evidence_context_sufficient: true,
            independent_verification_present: true,
            guardrail_weakening_detected: false,
            confidence_override_requested: false,
            within_constitutional_envelope: true,
            autonomous_expansion_requested: false,
            unsupervised_replication_requested: false,
        },
        invariant_outcomes,
        agi_metrics: arkhe_kernel::AttestedAgiMetrics::from(agi_test_gate::valid_agi_metrics()),
        issued_at: f.ctx.now.saturating_sub(1),
        expires_at: f.ctx.now.saturating_add(60),
        compute_receipt_digest: None,
    };
    arkhe_kernel::SignedConstitutionalAttestation::sign(payload, &attestation_signing_key())
        .expect("assinar atestação constitucional de benchmark")
}

fn broker(
    f: &Fixture,
    path: &std::path::Path,
    calls: Arc<AtomicUsize>,
) -> CapabilityBroker<AuthenticatedResolver<Allow>, SqliteDispatchJournal, Effect> {
    let verifier_vk = attestation_signing_key().verifying_key();
    CapabilityBroker::new(
        ContainmentGate::with_capability_gate(
            AuthenticatedResolver::new(Allow, f.ctx.clone()),
            arkhe_gate::Gate {
                capabilities: vec![arkhe_kernel::capability_for_intent(
                    &f.intent,
                    &f.policy,
                    u64::MAX,
                )],
            },
            arkhe_kernel::kill_switch_model::EStopState::Nominal,
        )
        .with_agi_gate_binding(agi_test_gate::test_agi_gate_binding())
        .with_attestation_verifying_key(verifier_vk)
        .with_safety_plane_client(Arc::new(NominalTestSafetyClient::new())),
        SqliteDispatchJournal::open(path).unwrap(),
        Effect { calls },
    )
    .with_agi_metrics(agi_test_gate::valid_agi_metrics())
    .with_constitutional_attestation(sign_test_attestation(f))
}

async fn execute(
    b: &mut CapabilityBroker<AuthenticatedResolver<Allow>, SqliteDispatchJournal, Effect>,
    f: &Fixture,
) -> Result<Vec<u8>, String> {
    let e = AuthenticatedEvidence {
        source: &f.store,
        worker: f.worker.digest(),
        request: &f.request,
    };
    b.execute(&f.intent, &f.worker, &f.policy, &e, &f.proof, &f.trust)
        .await
}

fn percentile_us(samples_ns: &mut [u128], p: f64) -> f64 {
    samples_ns.sort_unstable();
    if samples_ns.is_empty() {
        return 0.0;
    }
    let idx = ((samples_ns.len() - 1) as f64 * p).ceil() as usize;
    (samples_ns[idx.min(samples_ns.len() - 1)] as f64) / 1_000.0
}

async fn benchmark_sync_baseline_vs_async_worker() {
    let ops = 32usize;
    let sync_path = db();
    let async_path = db();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let sync_calls = Arc::new(AtomicUsize::new(0));
    let mut sync_latencies_ns = Vec::with_capacity(ops);
    let sync_start = Instant::now();
    for i in 0..ops {
        let f = fixture_at_with_nonce(
            (i % 200) as u8 + 1,
            now,
            format!("sync-bench-{i}").as_bytes(),
        );
        let mut sync_broker = broker(&f, &sync_path, Arc::clone(&sync_calls));
        let op_start = Instant::now();
        let receipt = execute(&mut sync_broker, &f)
            .await
            .expect("despacho síncrono de baseline falhou");
        sync_latencies_ns.push(op_start.elapsed().as_nanos());
        assert_eq!(receipt, b"receipt");
    }
    let sync_elapsed = sync_start.elapsed();
    assert_eq!(sync_calls.load(Ordering::Acquire), ops);

    let async_calls = Arc::new(AtomicUsize::new(0));
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Fixture>(ops);
    let async_calls_worker = Arc::clone(&async_calls);
    let async_path_worker = async_path.clone();
    let worker_handle = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("falha ao inicializar runtime do worker assíncrono");
        rt.block_on(async move {
            let mut processed = 0usize;
            while let Some(f) = rx.recv().await {
                let mut async_broker =
                    broker(&f, &async_path_worker, Arc::clone(&async_calls_worker));
                let receipt = execute(&mut async_broker, &f)
                    .await
                    .expect("despacho no worker assíncrono falhou");
                assert_eq!(receipt, b"receipt");
                processed += 1;
            }
            processed
        })
    });

    let mut async_enqueue_latencies_ns = Vec::with_capacity(ops);
    let async_start = Instant::now();
    for i in 0..ops {
        let f = fixture_at_with_nonce(
            (i % 200) as u8 + 1,
            now,
            format!("async-bench-{i}").as_bytes(),
        );
        let op_start = Instant::now();
        tx.send(f)
            .await
            .expect("falha ao enfileirar no worker assíncrono");
        async_enqueue_latencies_ns.push(op_start.elapsed().as_nanos());
    }
    let enqueue_elapsed = async_start.elapsed();
    drop(tx);
    let processed = worker_handle.join().expect("worker assíncrono falhou");
    let async_total_elapsed = async_start.elapsed();

    assert_eq!(processed, ops);
    assert_eq!(async_calls.load(Ordering::Acquire), ops);

    let sync_us_per_op = sync_elapsed.as_secs_f64() * 1_000_000.0 / (ops as f64);
    let async_enqueue_us_per_op = enqueue_elapsed.as_secs_f64() * 1_000_000.0 / (ops as f64);
    let async_total_us_per_op = async_total_elapsed.as_secs_f64() * 1_000_000.0 / (ops as f64);
    let sync_p99_us = percentile_us(&mut sync_latencies_ns, 0.99);
    let async_p99_us = percentile_us(&mut async_enqueue_latencies_ns, 0.99);
    println!(
        "=== benchmark_sync_baseline_vs_async_worker ({ops} ops) === sync={sync_us_per_op:.2}us/op async_enqueue={async_enqueue_us_per_op:.2}us/op async_total={async_total_us_per_op:.2}us/op | SYNC timer p99={sync_p99_us:.2}us | ASYNC timer p99={async_p99_us:.2}us"
    );

    let _ = std::fs::remove_file(&sync_path);
    let _ = std::fs::remove_file(format!("{}-wal", sync_path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", sync_path.display()));
    let _ = std::fs::remove_file(&async_path);
    let _ = std::fs::remove_file(format!("{}-wal", async_path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", async_path.display()));
}

fn main() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("falha ao inicializar runtime Tokio do benchmark");
    rt.block_on(benchmark_sync_baseline_vs_async_worker());
}
