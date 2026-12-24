//! Concurrent dispatch and duplicate-operation regression tests for
//! `AsyncCapabilityBroker`, `AsyncDispatchJournal`, and `HostPaymentExecutor`.
use arkhe_core::{
    evidence::{EvidenceEnvelope, EvidenceReader},
    formal_proof::{
        Ap2Flow, FormalPredicate, PaymentCheckpoint, PaymentExecution, PaymentPolicy, PaymentProof,
        ProofCarryingOutput,
    },
    work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
    worker::{CognitiveOperation, WorkerExecutionRecord},
    Digest32,
};
use arkhe_governance::{PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{
    broker::{AsyncCapabilityBroker, AsyncDispatchJournal, Reservation},
    ContainmentGate,
};
use arkhe_runtime::{
    ap2_role_connector::{
        ap2_role_service_router, build_signed_sd_jwt, make_sd_disclosure, sign_eddsa_jws,
        Ap2AttestRequest, Ap2RoleVerifier, Ap2RoleVerifierConfig, HttpAp2RoleConnector,
    },
    capability_broker_daemon::{
        HostPaymentChannel, HostPaymentChannelConfig, HostPaymentExecutor, HostPaymentReceipt,
    },
};
use arkhe_verify_core::{
    hash::sha256,
    mmr::{profile::AKG_MMR_V2_PROFILE_DIGEST_HEX, Mmr},
    payment,
};
use axum::{extract::State, http::StatusCode, routing::post, Json, Router};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::sync::Barrier;

struct TestKeys {
    issuer: SigningKey,
    holder: SigningKey,
    merchant: SigningKey,
    role: SigningKey,
    log: SigningKey,
}

impl TestKeys {
    fn deterministic() -> Self {
        Self {
            issuer: SigningKey::from_bytes(&[11; 32]),
            holder: SigningKey::from_bytes(&[12; 32]),
            merchant: SigningKey::from_bytes(&[13; 32]),
            role: SigningKey::from_bytes(&[14; 32]),
            log: SigningKey::from_bytes(&[15; 32]),
        }
    }
}

fn test_policy_binding() -> PolicyBinding {
    PolicyBinding {
        policy_id: "ap2-concurrent-test".into(),
        version: 1,
        policy_digest: Digest32([77; 32]),
    }
}

#[derive(Clone)]
struct PaymentResolver {
    payment_policy: PaymentPolicy,
    expected_policy_digest: Digest32,
}

impl PolicyResolver for PaymentResolver {
    fn required_worker_evidence(
        &self,
        _intent: &WorkIntent,
        _policy: &PolicyBinding,
    ) -> Option<arkhe_governance::EvidenceKindRequirement> {
        Some(arkhe_governance::EvidenceKindRequirement {
            allowed_modules: vec!["ap2-payment-analyzer".into()],
            allowed_operations: vec![CognitiveOperation::Analyze],
        })
    }

    fn required_formal_predicate(
        &self,
        _intent: &WorkIntent,
        policy: &PolicyBinding,
    ) -> Option<FormalPredicate> {
        if policy.policy_digest == self.expected_policy_digest {
            Some(FormalPredicate::PaymentMandate(self.payment_policy.clone()))
        } else {
            None
        }
    }

    fn resolve(&self, _intent: &WorkIntent, policy: &PolicyBinding) -> PolicyVerdict {
        if policy.policy_digest == self.expected_policy_digest {
            PolicyVerdict::Allow
        } else {
            PolicyVerdict::Deny("policy digest mismatch".into())
        }
    }
}

#[derive(Default)]
struct InMemoryEvidence {
    envelopes: Mutex<HashMap<Digest32, EvidenceEnvelope>>,
    formal_proofs: Mutex<HashMap<Digest32, ProofCarryingOutput>>,
}

impl InMemoryEvidence {
    fn admit_payment(
        &self,
        worker: &WorkerExecutionRecord,
        proof: PaymentProof,
        policy_digest: Digest32,
    ) {
        let worker_digest = worker.digest();
        let proof_output = ProofCarryingOutput::PaymentMandate(Box::new(proof));
        let proof_digest = proof_output.digest();
        {
            let mut env = self.envelopes.lock().unwrap();
            env.insert(
                worker_digest,
                EvidenceEnvelope {
                    record_hash: worker_digest,
                    kind: "WorkerExecutionRecord".into(),
                    subject: worker.input_digest,
                    payload_digest: worker_digest,
                    policy_digest: None,
                    causal_parents: vec![],
                },
            );
            env.insert(
                proof_digest,
                EvidenceEnvelope {
                    record_hash: proof_digest,
                    kind: "FormalProof".into(),
                    subject: worker_digest,
                    payload_digest: proof_digest,
                    policy_digest: Some(policy_digest),
                    causal_parents: vec![worker_digest, worker.input_digest],
                },
            );
        }
        self.formal_proofs
            .lock()
            .unwrap()
            .insert(worker_digest, proof_output);
    }
}

#[async_trait::async_trait]
impl EvidenceReader for InMemoryEvidence {
    async fn get(&self, record_hash: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
        Ok(self.envelopes.lock().unwrap().get(&record_hash).cloned())
    }

    async fn formal_proof(
        &self,
        worker_digest: Digest32,
    ) -> Result<Option<ProofCarryingOutput>, String> {
        Ok(self
            .formal_proofs
            .lock()
            .unwrap()
            .get(&worker_digest)
            .cloned())
    }
}

#[derive(Clone)]
enum SlotStatus {
    Uncertain,
    Completed(Vec<u8>),
}

struct SlotEntry {
    binding: Digest32,
    status: SlotStatus,
}

#[derive(Default)]
struct JournalState {
    slots: HashMap<(String, Digest32), SlotEntry>,
    closed_mandates: HashMap<Digest32, (String, Digest32)>,
}

/// Concurrent in-memory `AsyncDispatchJournal` using a short-lived `std::sync::Mutex`
/// never held across `.await`, mirroring PostgreSQL's atomic row-lock semantics.
#[derive(Default)]
struct ConcurrentMemoryJournal {
    state: Mutex<JournalState>,
}

#[async_trait::async_trait]
impl AsyncDispatchJournal for ConcurrentMemoryJournal {
    async fn reserve(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
    ) -> Result<Reservation, String> {
        let mut st = self.state.lock().unwrap();
        let key = (caller.to_owned(), operation);
        if let Some(existing) = st.slots.get(&key) {
            if existing.binding != binding {
                return Err("broker parameter/policy conflict".into());
            }
            return Ok(match &existing.status {
                SlotStatus::Completed(r) => Reservation::Replay(r.clone()),
                SlotStatus::Uncertain => Reservation::Uncertain,
            });
        }
        st.slots.insert(
            key,
            SlotEntry {
                binding,
                status: SlotStatus::Uncertain,
            },
        );
        Ok(Reservation::Acquired)
    }

    async fn reserve_payment(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        closed_mandate: Digest32,
        _nonce: Option<Digest32>,
    ) -> Result<Reservation, String> {
        let mut st = self.state.lock().unwrap();
        let key = (caller.to_owned(), operation);
        if let Some(existing) = st.slots.get(&key) {
            if existing.binding != binding {
                return Err("broker parameter/policy conflict".into());
            }
            if st.closed_mandates.get(&closed_mandate) != Some(&key) {
                return Err("closed-mandate consumption binding missing".into());
            }
            return Ok(match &existing.status {
                SlotStatus::Completed(r) => Reservation::Replay(r.clone()),
                SlotStatus::Uncertain => Reservation::Uncertain,
            });
        }
        if st.closed_mandates.contains_key(&closed_mandate) {
            return Err("closed mandate already consumed".into());
        }
        st.closed_mandates.insert(closed_mandate, key.clone());
        st.slots.insert(
            key,
            SlotEntry {
                binding,
                status: SlotStatus::Uncertain,
            },
        );
        Ok(Reservation::Acquired)
    }

    async fn complete(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        receipt: &[u8],
    ) -> Result<(), String> {
        let mut st = self.state.lock().unwrap();
        let key = (caller.to_owned(), operation);
        let entry = st
            .slots
            .get_mut(&key)
            .ok_or_else(|| "missing dispatch slot".to_owned())?;
        if entry.binding != binding || !matches!(entry.status, SlotStatus::Uncertain) {
            return Err("invalid broker completion transition".into());
        }
        entry.status = SlotStatus::Completed(receipt.to_vec());
        Ok(())
    }
}

const TEST_AP2_DELEGATION_KEY: &[u8] = b"test-ap2-role-delegation-key-32b!";

async fn spawn_local_ap2_role_service(keys: &TestKeys) -> (String, tokio::task::JoinHandle<()>) {
    let mut trusted_issuer_keys = BTreeMap::new();
    trusted_issuer_keys.insert(
        "https://cp.arkhe.test".into(),
        keys.issuer.verifying_key().to_bytes(),
    );
    let mut trusted_checkout_keys = BTreeMap::new();
    trusted_checkout_keys.insert(
        "https://merchant.arkhe.test".into(),
        keys.merchant.verifying_key().to_bytes(),
    );
    let verifier = Arc::new(
        Ap2RoleVerifier::new(Ap2RoleVerifierConfig {
            role_id: "arkhe-ap2-role-1".into(),
            role_signing_key: keys.role.clone(),
            trusted_issuer_keys,
            trusted_checkout_keys,
        })
        .unwrap(),
    );
    let auth_config = Arc::new(arkhe_runtime::http_auth::HttpAuthConfig {
        static_token: String::new(),
        static_actor: String::new(),
        allow_static_dev_token: false,
        delegation_key: Some(TEST_AP2_DELEGATION_KEY.to_vec()),
        jti_replay_cache: Arc::new(arkhe_runtime::http_auth::JtiReplayCache::default()),
        fencing_epoch_guard: Arc::new(arkhe_runtime::http_auth::FencingEpochGuard::default()),
    });
    let app = ap2_role_service_router(verifier, auth_config);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

async fn build_payment_bundles(
    connector: &HttpAp2RoleConnector,
    keys: &TestKeys,
    specs: &[(&str, &[u8])],
    now: i64,
) -> (
    PaymentPolicy,
    Vec<(WorkIntent, WorkerExecutionRecord, PaymentProof)>,
) {
    let instrument_digest = Digest32([0x42; 32]);
    let checkout_jwt = sign_eddsa_jws(
        Some("jwt"),
        &json!({
            "iss": "https://merchant.arkhe.test",
            "payee": "merchant-acquirer-01",
            "currency": "BRL",
            "amount_minor": 12500,
            "network": "pix-sandbox",
            "iat": now - 15
        }),
        &keys.merchant,
    )
    .unwrap();
    let checkout_sha256 = sha256(checkout_jwt.as_bytes());
    let disclosures = vec![
        make_sd_disclosure("s1", "network", json!("pix-sandbox")).unwrap(),
        make_sd_disclosure("s2", "payee", json!("merchant-acquirer-01")).unwrap(),
        make_sd_disclosure("s3", "currency", json!("BRL")).unwrap(),
        make_sd_disclosure("s4", "amount_minor", json!(12500)).unwrap(),
        make_sd_disclosure(
            "s5",
            "instrument_digest",
            json!(hex::encode(instrument_digest.0)),
        )
        .unwrap(),
        make_sd_disclosure("s6", "checkout_sha256", json!(hex::encode(checkout_sha256))).unwrap(),
    ];
    let expected_exec = PaymentExecution {
        network: "pix-sandbox".into(),
        payee: "merchant-acquirer-01".into(),
        currency: "BRL".into(),
        amount_minor: 12500,
        instrument_digest,
        checkout_sha256,
    };

    let mut prepared = Vec::with_capacity(specs.len());
    let mut leaves = Vec::with_capacity(specs.len());
    for (jti, request_id) in specs {
        let challenge = connector.request_challenge("tenant-test").await.unwrap();
        let closed_sd_jwt = build_signed_sd_jwt(
            &keys.issuer,
            &keys.holder,
            "https://cp.arkhe.test",
            jti,
            now - 10,
            now + 300,
            &disclosures,
            &challenge.aud,
            &challenge.nonce,
            now - 2,
        )
        .unwrap();
        let intent = WorkIntent {
            intent_type: WorkIntentType::ApproveExpense,
            requested_by: "sandbox-agent-01".into(),
            request_identity: RequestIdentity::new(request_id),
            target: payment::closed_digest(&closed_sd_jwt),
            parameters_digest: expected_exec.digest(),
            context: vec![],
            context_refs: vec![],
            claimed_created_at: now * 1_000_000_000,
        };
        let attest_resp = connector
            .request_attestation(
                "tenant-test",
                &Ap2AttestRequest {
                    flow: Ap2Flow::Direct,
                    principal: intent.requested_by.clone(),
                    operation_id: intent.operation_id(),
                    policy_digest: test_policy_binding().policy_digest,
                    closed_sd_jwt: closed_sd_jwt.clone(),
                    open_sd_jwt: None,
                    checkout_jwt: checkout_jwt.clone(),
                    now,
                },
            )
            .await
            .unwrap();
        leaves.push(closed_sd_jwt.as_bytes().to_vec());
        prepared.push((*jti, closed_sd_jwt, intent, attest_resp));
    }

    let mmr = Mmr::from_raw_leaves(&leaves);
    let root = mmr.root();
    let checkpoint = PaymentCheckpoint {
        profile_digest: AKG_MMR_V2_PROFILE_DIGEST_HEX.into(),
        root,
        leaf_count: leaves.len() as u32,
        issued_at: now - 5,
    };
    let checkpoint_signature = keys.log.sign(&checkpoint.digest().0).to_bytes().to_vec();

    let mut out = Vec::with_capacity(prepared.len());
    for (idx, (jti, closed_sd_jwt, mut intent, attest_resp)) in prepared.into_iter().enumerate() {
        let inclusion_proof = mmr.generate_proof(idx).unwrap();
        let proof = PaymentProof {
            role: attest_resp.role.clone(),
            role_signature: attest_resp.role_signature,
            closed_sd_jwt,
            open_sd_jwt: None,
            checkout_jwt: checkout_jwt.clone(),
            checkpoint_signature: checkpoint_signature.clone(),
            leaf_index: idx as u32,
            proof: inclusion_proof,
        };
        let worker = WorkerExecutionRecord {
            classification: None,
            operation: Some(CognitiveOperation::Analyze),
            module_id: "ap2-payment-analyzer".into(),
            module_version: "1.0.0".into(),
            input_digest: proof.role.digest(),
            output_digest: expected_exec.digest(),
            evidence_refs: vec![],
            confidence_bps: Some(10000),
            uncertainty_note: None,
            execution_id: format!("exec-{jti}"),
            formal_invariant_proof: None,
        };
        intent.context = vec![
            ContextEntry {
                kind: ContextKind::SourceReport,
                hash: proof.role.digest(),
            },
            ContextEntry {
                kind: ContextKind::AnalysisRecord,
                hash: worker.digest(),
            },
        ];
        out.push((intent, worker, proof));
    }

    let payment_policy = PaymentPolicy {
        version: 1,
        role_id: "arkhe-ap2-role-1".into(),
        role_public_key: keys.role.verifying_key().to_bytes(),
        log_public_key: keys.log.verifying_key().to_bytes(),
        retained_checkpoint: checkpoint,
        now: now + 2,
        max_role_age: 60,
        max_checkpoint_age: 60,
        pinned_jwks: None,
    };
    (payment_policy, out)
}

async fn build_payment_bundle(
    connector: &HttpAp2RoleConnector,
    keys: &TestKeys,
    jti: &str,
    request_id: &[u8],
    now: i64,
) -> (
    WorkIntent,
    WorkerExecutionRecord,
    PaymentPolicy,
    PaymentProof,
) {
    let (payment_policy, mut bundles) =
        build_payment_bundles(connector, keys, &[(jti, request_id)], now).await;
    let (intent, worker, proof) = bundles.remove(0);
    (intent, worker, payment_policy, proof)
}

#[derive(Clone)]
struct MockProviderState {
    delay: Duration,
    calls: Arc<AtomicUsize>,
    fail: bool,
}

async fn mock_provider_handler(
    State(state): State<MockProviderState>,
    Json(payload): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    state.calls.fetch_add(1, Ordering::SeqCst);
    if !state.delay.is_zero() {
        tokio::time::sleep(state.delay).await;
    }
    if state.fail {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let op_id = payload["operation_id"].as_str().unwrap_or("unknown");
    Ok(Json(json!({
        "rail_receipt_id": format!("rail-{op_id}"),
        "status": "settled",
    })))
}

async fn spawn_mock_provider(
    delay: Duration,
    fail: bool,
) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let state = MockProviderState {
        delay,
        calls: Arc::clone(&calls),
        fail,
    };
    let app = Router::new()
        .route("/pay", post(mock_provider_handler))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}/pay"), calls, handle)
}

fn make_host_payment_executor(provider_url: String) -> HostPaymentExecutor {
    let mut channels = BTreeMap::new();
    channels.insert(
        "pix-sandbox".to_string(),
        HostPaymentChannel {
            channel_id: "ap2-settlement".into(),
            settlement_rail: provider_url,
            credential_secret: "secret-api-key-0123456789".into(),
            allowed_currencies: vec!["BRL".into()],
            max_amount_minor: 1_000_000,
        },
    );
    let cfg = HostPaymentChannelConfig { channels };
    HostPaymentExecutor::new_with_client(
        cfg,
        SigningKey::from_bytes(&[99; 32]),
        reqwest::Client::new(),
        true,
    )
    .unwrap()
}

fn unix_now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_eight_way_payment_dispatch_runs_in_parallel_under_600ms() {
    let keys = TestKeys::deterministic();
    let now = unix_now_secs();
    let (role_url, role_handle) = spawn_local_ap2_role_service(&keys).await;
    let connector = HttpAp2RoleConnector::new(role_url, TEST_AP2_DELEGATION_KEY.to_vec()).unwrap();
    let (provider_url, provider_calls, provider_handle) =
        spawn_mock_provider(Duration::from_millis(200), false).await;

    let evidence = Arc::new(InMemoryEvidence::default());
    let policy_binding = test_policy_binding();
    let jtis: Vec<String> = (0..8)
        .map(|idx| format!("mandate-parallel-{idx}"))
        .collect();
    let req_ids: Vec<String> = (0..8).map(|idx| format!("req-parallel-{idx}")).collect();
    let specs: Vec<(&str, &[u8])> = jtis
        .iter()
        .zip(req_ids.iter())
        .map(|(jti, req_id)| (jti.as_str(), req_id.as_bytes()))
        .collect();
    let (payment_policy, built) = build_payment_bundles(&connector, &keys, &specs, now).await;
    let mut bundles = Vec::with_capacity(8);
    for (intent, worker, proof) in built {
        evidence.admit_payment(&worker, proof, policy_binding.policy_digest);
        bundles.push((intent, worker));
    }

    let resolver = PaymentResolver {
        payment_policy,
        expected_policy_digest: policy_binding.policy_digest,
    };
    let journal = Arc::new(ConcurrentMemoryJournal::default());
    let executor = make_host_payment_executor(provider_url);
    let capabilities = bundles
        .iter()
        .map(|(intent, _)| arkhe_kernel::capability_for_intent(intent, &policy_binding, u64::MAX))
        .collect();
    let broker = Arc::new(AsyncCapabilityBroker::new(
        ContainmentGate::with_capability_gate(
            resolver,
            arkhe_gate::Gate { capabilities },
            arkhe_kernel::kill_switch_model::EStopState::Nominal,
        ),
        journal,
        executor,
    ));

    let barrier = Arc::new(Barrier::new(8));
    let start = Instant::now();
    let mut handles = Vec::with_capacity(8);
    for (intent, worker) in bundles {
        let broker = Arc::clone(&broker);
        let evidence = Arc::clone(&evidence);
        let policy = policy_binding.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            let receipt = broker
                .execute_payment(&intent, &worker, &policy, evidence.as_ref())
                .await
                .expect("concurrent payment dispatch must succeed");
            (intent.operation_id().to_hex(), receipt)
        }));
    }

    for h in handles {
        let (op_hex, receipt) = h.await.unwrap();
        let parsed: HostPaymentReceipt = serde_json::from_slice(&receipt).unwrap();
        assert_eq!(parsed.receipt_id, format!("rail-{op_hex}"));
        assert_eq!(parsed.operation_id.to_hex(), op_hex);
    }
    let elapsed = start.elapsed();

    assert_eq!(provider_calls.load(Ordering::SeqCst), 8);
    assert!(
        elapsed < Duration::from_millis(600),
        "8 concurrent 200ms provider dispatches took {elapsed:?} (expected < 600ms; serialized execution would take >= 1600ms)"
    );

    role_handle.abort();
    provider_handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_eight_way_duplicate_operation_executes_provider_at_most_once() {
    let keys = TestKeys::deterministic();
    let now = unix_now_secs();
    let (role_url, role_handle) = spawn_local_ap2_role_service(&keys).await;
    let connector = HttpAp2RoleConnector::new(role_url, TEST_AP2_DELEGATION_KEY.to_vec()).unwrap();
    let (provider_url, provider_calls, provider_handle) =
        spawn_mock_provider(Duration::from_millis(200), false).await;

    let evidence = Arc::new(InMemoryEvidence::default());
    let policy_binding = test_policy_binding();
    let (intent, worker, payment_policy, proof) =
        build_payment_bundle(&connector, &keys, "mandate-dup-0", b"req-dup-0", now).await;
    evidence.admit_payment(&worker, proof, policy_binding.policy_digest);

    let resolver = PaymentResolver {
        payment_policy,
        expected_policy_digest: policy_binding.policy_digest,
    };
    let journal = Arc::new(ConcurrentMemoryJournal::default());
    let executor = make_host_payment_executor(provider_url);
    let broker = Arc::new(AsyncCapabilityBroker::new(
        ContainmentGate::with_capability_gate(
            resolver,
            arkhe_gate::Gate {
                capabilities: vec![arkhe_kernel::capability_for_intent(
                    &intent,
                    &policy_binding,
                    u64::MAX,
                )],
            },
            arkhe_kernel::kill_switch_model::EStopState::Nominal,
        ),
        journal,
        executor,
    ));

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);
    for _ in 0..8 {
        let broker = Arc::clone(&broker);
        let evidence = Arc::clone(&evidence);
        let policy = policy_binding.clone();
        let intent = intent.clone();
        let worker = worker.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            broker
                .execute_payment(&intent, &worker, &policy, evidence.as_ref())
                .await
        }));
    }

    let mut successes = Vec::new();
    let mut conflicts = 0usize;
    for h in handles {
        match h.await.unwrap() {
            Ok(receipt) => successes.push(receipt),
            Err(err) => {
                assert!(
                    err.contains("manual reconciliation required") || err.contains("conflict"),
                    "unexpected error for concurrent duplicate operation: {err}"
                );
                conflicts += 1;
            }
        }
    }

    assert_eq!(
        provider_calls.load(Ordering::SeqCst),
        1,
        "provider must be invoked at most once for duplicate concurrent operations"
    );
    assert!(
        !successes.is_empty(),
        "at least the winning request must succeed"
    );
    assert_eq!(successes.len() + conflicts, 8);
    for r in &successes {
        assert_eq!(r, &successes[0], "all replayed receipts must match");
    }

    // Subsequent retry after completion returns deterministic Replay without re-invoking provider.
    let replayed = broker
        .execute_payment(&intent, &worker, &policy_binding, evidence.as_ref())
        .await
        .expect("replay after completion must return persisted receipt");
    assert_eq!(replayed, successes[0]);
    assert_eq!(provider_calls.load(Ordering::SeqCst), 1);

    role_handle.abort();
    provider_handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn provider_failure_leaves_slot_uncertain_without_retrying() {
    let keys = TestKeys::deterministic();
    let now = unix_now_secs();
    let (role_url, role_handle) = spawn_local_ap2_role_service(&keys).await;
    let connector = HttpAp2RoleConnector::new(role_url, TEST_AP2_DELEGATION_KEY.to_vec()).unwrap();
    let (provider_url, provider_calls, provider_handle) =
        spawn_mock_provider(Duration::from_millis(10), true).await;

    let evidence = Arc::new(InMemoryEvidence::default());
    let policy_binding = test_policy_binding();
    let (intent, worker, payment_policy, proof) =
        build_payment_bundle(&connector, &keys, "mandate-fail-0", b"req-fail-0", now).await;
    evidence.admit_payment(&worker, proof, policy_binding.policy_digest);

    let resolver = PaymentResolver {
        payment_policy,
        expected_policy_digest: policy_binding.policy_digest,
    };
    let journal = Arc::new(ConcurrentMemoryJournal::default());
    let executor = make_host_payment_executor(provider_url);
    let broker = AsyncCapabilityBroker::new(
        ContainmentGate::with_capability_gate(
            resolver,
            arkhe_gate::Gate {
                capabilities: vec![arkhe_kernel::capability_for_intent(
                    &intent,
                    &policy_binding,
                    u64::MAX,
                )],
            },
            arkhe_kernel::kill_switch_model::EStopState::Nominal,
        ),
        journal,
        executor,
    );

    let first_err = broker
        .execute_payment(&intent, &worker, &policy_binding, evidence.as_ref())
        .await
        .unwrap_err();
    assert!(first_err.contains("settlement rail rejected payment"));

    let second_err = broker
        .execute_payment(&intent, &worker, &policy_binding, evidence.as_ref())
        .await
        .unwrap_err();
    assert!(second_err.contains("manual reconciliation required"));
    assert_eq!(provider_calls.load(Ordering::SeqCst), 1);

    role_handle.abort();
    provider_handle.abort();
}

#[tokio::test(flavor = "current_thread")]
async fn ap2_role_connector_enforces_shared_http_egress_controls() {
    use arkhe_runtime_client::http_egress::MAX_HTTP_RESPONSE_BYTES;
    use axum::{
        http::{header, HeaderMap, StatusCode},
        routing::{any, post},
        Router,
    };
    use std::sync::atomic::AtomicBool;

    // 1. Rejeita destinos de metadados/link-local, userinfo e http externo (anti-SSRF).
    for forbidden_url in [
        "https://169.254.169.254/latest/meta-data/",
        "http://169.254.169.254/latest/meta-data/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://[fe80::1]/ap2",
        "https://user:pass@ap2.example.com",
        "http://ap2.example.com",
    ] {
        assert!(
            HttpAp2RoleConnector::new(forbidden_url, TEST_AP2_DELEGATION_KEY.to_vec()).is_err(),
            "HttpAp2RoleConnector deve rejeitar {forbidden_url}"
        );
    }

    // 2. Servidor loopback para validar HTTP 302 sem vazamento de Authorization e corpo > 2 MiB.
    let redirect_hits = Arc::new(AtomicUsize::new(0));
    let auth_leaked = Arc::new(AtomicBool::new(false));
    let hits_clone = Arc::clone(&redirect_hits);
    let leaked_clone = Arc::clone(&auth_leaked);

    let app = Router::new()
        .route(
            "/redirect/v1/ap2/challenge",
            post(|| async {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, "/redirect-target")],
                    "redirecting",
                )
            }),
        )
        .route(
            "/redirect-target",
            any(move |headers: HeaderMap| {
                let hits = Arc::clone(&hits_clone);
                let leaked = Arc::clone(&leaked_clone);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    if headers.contains_key(header::AUTHORIZATION) {
                        leaked.store(true, Ordering::SeqCst);
                    }
                    (StatusCode::OK, "leaked")
                }
            }),
        )
        .route(
            "/oversized/v1/ap2/challenge",
            post(|| async {
                let body = format!(
                    r#"{{"nonce":"n","expires_at":1,"padding":"{}"}}"#,
                    "a".repeat(MAX_HTTP_RESPONSE_BYTES + 1024)
                );
                (StatusCode::OK, body)
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let redirect_connector = HttpAp2RoleConnector::new(
        format!("http://{addr}/redirect"),
        TEST_AP2_DELEGATION_KEY.to_vec(),
    )
    .unwrap();
    let redirect_err = redirect_connector
        .request_challenge("tenant-egress")
        .await
        .expect_err("HTTP 302 no conector AP2 deve ser rejeitado sem seguir redirecionamento");
    assert!(
        redirect_err.contains("302"),
        "esperado erro HTTP 302, obtido: {redirect_err}"
    );
    assert_eq!(redirect_hits.load(Ordering::SeqCst), 0);
    assert!(!auth_leaked.load(Ordering::SeqCst));

    let oversized_connector = HttpAp2RoleConnector::new(
        format!("http://{addr}/oversized"),
        TEST_AP2_DELEGATION_KEY.to_vec(),
    )
    .unwrap();
    let oversized_err = oversized_connector
        .request_challenge("tenant-egress")
        .await
        .expect_err("resposta > 2 MiB no conector AP2 deve ser rejeitada");
    assert!(
        oversized_err.contains("exceeds maximum size limit"),
        "esperado erro de limite de tamanho, obtido: {oversized_err}"
    );

    server.abort();
}

#[tokio::test(flavor = "current_thread")]
async fn http_ap2_role_connector_enforces_ssrf_no_redirect_and_bounded_body() {
    use arkhe_runtime::portable_wer::MAX_HTTP_RESPONSE_BYTES;
    use axum::http::{header, HeaderMap};
    use std::sync::atomic::AtomicBool;

    // 1. Fail-closed URL validation: reject non-loopback http://, metadata/link-local, and userinfo.
    for forbidden_url in [
        "http://ap2-role.example.com",
        "http://localhost.evil.com",
        "https://169.254.169.254/latest/meta-data/",
        "http://169.254.169.254/latest/meta-data/",
        "https://user:pass@ap2-role.example.com",
    ] {
        assert!(
            HttpAp2RoleConnector::new(forbidden_url, TEST_AP2_DELEGATION_KEY.to_vec()).is_err(),
            "HttpAp2RoleConnector::new must reject {forbidden_url}"
        );
    }

    // 2. Hostile loopback server testing HTTP 302 redirect (no Bearer HMAC leak) and >2 MiB body.
    let redirect_hits = Arc::new(AtomicUsize::new(0));
    let redirect_leaked_auth = Arc::new(AtomicBool::new(false));
    let hits_clone = Arc::clone(&redirect_hits);
    let leaked_clone = Arc::clone(&redirect_leaked_auth);

    let redirect_app = Router::new()
        .route(
            "/v1/ap2/challenge",
            post(|| async {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, "/redirect-target")],
                    "redirecting",
                )
            }),
        )
        .route(
            "/v1/ap2/attest",
            post(|| async {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, "/redirect-target")],
                    "redirecting",
                )
            }),
        )
        .route(
            "/redirect-target",
            axum::routing::any(move |headers: HeaderMap| {
                let hits = Arc::clone(&hits_clone);
                let leaked = Arc::clone(&leaked_clone);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    if headers.contains_key(header::AUTHORIZATION) {
                        leaked.store(true, Ordering::SeqCst);
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "role_id": "leaked",
                            "nonce": "leaked",
                            "issued_at": 1,
                            "expires_at": 2
                        })),
                    )
                }
            }),
        );
    let redirect_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redirect_addr = redirect_listener.local_addr().unwrap();
    let redirect_task = tokio::spawn(async move {
        let _ = axum::serve(redirect_listener, redirect_app).await;
    });

    let redirect_connector = HttpAp2RoleConnector::new(
        format!("http://{redirect_addr}"),
        TEST_AP2_DELEGATION_KEY.to_vec(),
    )
    .expect("loopback redirect test connector must construct");
    let ch_err = redirect_connector
        .request_challenge("tenant-sec")
        .await
        .expect_err("HTTP 302 on challenge must fail closed");
    assert!(
        ch_err.contains("302"),
        "expected HTTP 302 challenge error, got: {ch_err}"
    );
    let attest_req = Ap2AttestRequest {
        flow: Ap2Flow::Direct,
        principal: "agent-sec".into(),
        operation_id: Digest32([1u8; 32]),
        policy_digest: Digest32([2u8; 32]),
        closed_sd_jwt: "dummy.jwt.sig".into(),
        open_sd_jwt: None,
        checkout_jwt: "dummy.checkout.sig".into(),
        now: 1_700_000_000,
    };
    let at_err = redirect_connector
        .request_attestation("tenant-sec", &attest_req)
        .await
        .expect_err("HTTP 302 on attest must fail closed");
    assert!(
        at_err.contains("302"),
        "expected HTTP 302 attest error, got: {at_err}"
    );
    assert_eq!(
        redirect_hits.load(Ordering::SeqCst),
        0,
        "redirect target must never be contacted"
    );
    assert!(
        !redirect_leaked_auth.load(Ordering::SeqCst),
        "Bearer HMAC token must never leak across HTTP 302 redirect"
    );

    // 3. Oversized (>2 MiB) response body must be rejected without unbounded allocation.
    let oversized_app = Router::new()
        .route(
            "/v1/ap2/challenge",
            post(|| async {
                let pad = "a".repeat(MAX_HTTP_RESPONSE_BYTES + 1024);
                (
                    StatusCode::OK,
                    Json(json!({
                        "role_id": "oversized",
                        "nonce": pad,
                        "issued_at": 1,
                        "expires_at": 2
                    })),
                )
            }),
        )
        .route(
            "/v1/ap2/attest",
            post(|| async {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "e".repeat(MAX_HTTP_RESPONSE_BYTES + 1024),
                )
            }),
        );
    let oversized_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let oversized_addr = oversized_listener.local_addr().unwrap();
    let oversized_task = tokio::spawn(async move {
        let _ = axum::serve(oversized_listener, oversized_app).await;
    });

    let oversized_connector = HttpAp2RoleConnector::new(
        format!("http://{oversized_addr}"),
        TEST_AP2_DELEGATION_KEY.to_vec(),
    )
    .expect("loopback oversized test connector must construct");
    let oversized_ch_err = oversized_connector
        .request_challenge("tenant-sec")
        .await
        .expect_err("oversized 200 challenge body > 2 MiB must be rejected");
    assert!(
        oversized_ch_err.contains("maximum size limit"),
        "expected bounded-body size limit error on challenge, got: {oversized_ch_err}"
    );
    let oversized_at_err = oversized_connector
        .request_attestation("tenant-sec", &attest_req)
        .await
        .expect_err("oversized 500 attest body > 2 MiB must be rejected");
    assert!(
        oversized_at_err.contains("maximum size limit"),
        "expected bounded-body size limit error on attest, got: {oversized_at_err}"
    );

    redirect_task.abort();
    oversized_task.abort();
}
