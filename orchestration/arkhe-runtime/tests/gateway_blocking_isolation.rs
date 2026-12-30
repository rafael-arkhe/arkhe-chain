#![cfg(feature = "sqlite-activation")]
//! Regression test and latency benchmark verifying that blocking SQLite WAL writes and
//! synchronous `HttpWebhook` waits in `governed_gateway` and `solana_swap_gateway` do not
//! starve co-hosted Axum routes on a 2-worker Tokio runtime.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arkhe_core::work::WorkIntentType;
use arkhe_governance::activation::{candidate_digest, Proposal, TargetKind, PROPOSAL_SCHEMA};
use arkhe_governance::policy_bundle::{sign_policy_bundle, PolicyPayload, TrustStore};
use arkhe_kernel::activation_sqlite::SqliteActivationStore;
use arkhe_kernel::governed_execution::{ActivePolicyDocument, ACTIVE_POLICY_SCHEMA};
use arkhe_kernel::solana_swap_sqlite::SqliteSolanaSwapStore;
use arkhe_runtime::governed_executor::{
    AllowlistedCapabilitiesConfig, AllowlistedCapabilityEntry, AllowlistedCapabilityExecutor,
    CapabilityTarget,
};
use arkhe_runtime::governed_gateway::{
    self, ActivatePolicyRequest, EffectFn, GovernedExecuteRequest, GovernedGatewayState,
};
use arkhe_runtime::solana_swap_gateway::{self, SolanaSwapGatewayState};
use arkhe_verify_core::rfc9421::{
    base64_encode, sign_0x_http_response, HttpRequestEvidence, HttpResponseEvidence,
};
use arkhe_verify_core::solana_swap::{
    base58_encode, CoveredSwapProgramProfile, SolanaSwapPolicy, ZEROX_SETTLER_PROGRAM_ID,
};
use axum::routing::get;
use axum::Router;
use ed25519_dalek::SigningKey;
use serde_json::json;

const TOKEN: &str = "blocking-isolation-test-token";
const ACTOR: &str = "agent-blocking-isolation";
const POLICY_ID: &str = "arkhe-isolation-policy";
const AGENT_ID: &str = "550e8400-e29b-41d4-a716-446655440000";
const POLICY_KEY_ID: &str = "dev-founder-policy-key";
const REVIEWER_KEY_ID: &str = "dev-human-reviewer-key";
const RECEIPT_KEY_ID: &str = "dev-kernel-receipt-key";
const CHECKPOINT_KEY_ID: &str = "dev-mmr-checkpoint-key";
const TEST_0X_KEY_ID: &str = "0x-test-fixture-key-1";
const ISSUED_AT: i64 = 1_795_132_800;
const EXPIRES_AT: i64 = 1_797_724_800;
const NOW: i64 = 1_795_270_000;
const SWAP_CREATED: i64 = 1_760_000_000;
const SWAP_NOW: i64 = 1_760_000_020;

struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    fn new(prefix: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "arkhe-blocking-{prefix}-{}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn spawn_delayed_webhook_server(delay: Duration) -> String {
    let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind mock webhook");
    let addr = listener.local_addr().expect("webhook local addr");
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut stream = stream;
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                std::thread::sleep(delay);
                let body = r#"{"ok":true}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            });
        }
    });
    format!("http://{addr}/webhook")
}

fn build_governed_state(dir: &Path, webhook_url: String) -> Arc<GovernedGatewayState> {
    let policy_signer = SigningKey::from_bytes(&[11; 32]);
    let reviewer_signer = SigningKey::from_bytes(&[44; 32]);
    let receipt_signer = SigningKey::from_bytes(&[22; 32]);
    let checkpoint_signer = SigningKey::from_bytes(&[33; 32]);

    let mut policy_trust = TrustStore::new();
    policy_trust
        .insert_signing(POLICY_KEY_ID, &policy_signer)
        .unwrap();
    let mut reviewer_trust = TrustStore::new();
    reviewer_trust
        .insert_signing(REVIEWER_KEY_ID, &reviewer_signer)
        .unwrap();

    let cfg = AllowlistedCapabilitiesConfig {
        capabilities: vec![AllowlistedCapabilityEntry {
            intent_type: WorkIntentType::DraftDocument,
            target: CapabilityTarget::HttpWebhook {
                url: webhook_url,
                timeout_ms: 10_000,
                authorization_header: None,
            },
        }],
    };
    let executor = Arc::new(AllowlistedCapabilityExecutor::new(cfg).unwrap());
    let effect: Arc<EffectFn> = Arc::new(move |intent, input| {
        let agi_metrics = arkhe_kernel::AgiAuthorizationMetrics {
            transition: arkhe_agi_lean_bridge::AgiTransitionMetrics {
                prev: arkhe_agi_lean_bridge::AgiStateMetrics {
                    safety_e6: 950_000,
                    utility_e6: 850_000,
                    capability_e6: 800_000,
                },
                prev_violations: 0,
                next: arkhe_agi_lean_bridge::AgiStateMetrics {
                    safety_e6: 950_000,
                    utility_e6: 850_000,
                    capability_e6: 850_000,
                },
                next_violations: 0,
            },
            perturbed: None,
            rsi_step_delta: None,
        };
        executor.execute_with_agi_metrics(intent, input, &agi_metrics)
    });

    let store = SqliteActivationStore::open(&dir.join("governed.sqlite"), 5_000).unwrap();
    let clock_now = Arc::new(AtomicI64::new(NOW));
    let clock = Arc::new(move || clock_now.load(Ordering::SeqCst));

    struct AllowAllTestWarden;

    #[async_trait::async_trait]
    impl arkhe_warden::WardenClient for AllowAllTestWarden {
        async fn check_grant(
            &self,
            request: &arkhe_warden::CheckGrantRequest,
        ) -> Result<arkhe_warden::GrantCheckDecision, arkhe_warden::WardenError> {
            Ok(arkhe_warden::GrantCheckDecision::Allow {
                epoch: 1,
                checked_at_unix: request.now_unix,
            })
        }

        async fn revoke_grant(
            &self,
            _grant_id: &str,
            _principal: &str,
            _reason: &str,
        ) -> Result<arkhe_warden::RevokedGrantRecord, arkhe_warden::WardenError> {
            Err(arkhe_warden::WardenError::Protocol("unused in test".into()))
        }

        async fn engage_halt(
            &self,
            _reason: &str,
        ) -> Result<arkhe_warden::WardenHaltState, arkhe_warden::WardenError> {
            Err(arkhe_warden::WardenError::Protocol("unused in test".into()))
        }

        async fn reset_with_signed_order(
            &self,
            _signed_order: &arkhe_warden::SignedWardenOrder,
        ) -> Result<arkhe_warden::WardenHaltState, arkhe_warden::WardenError> {
            Err(arkhe_warden::WardenError::Protocol("unused in test".into()))
        }

        async fn record_outcome(
            &self,
            _order_id: &str,
            _target_address: &str,
            _outcome: arkhe_warden::KillHookOutcome,
            _detail: &str,
        ) -> Result<arkhe_warden::OutcomeReportRecord, arkhe_warden::WardenError> {
            Err(arkhe_warden::WardenError::Protocol("unused in test".into()))
        }

        async fn check_zombie_bounds(&self) -> Result<usize, arkhe_warden::WardenError> {
            Err(arkhe_warden::WardenError::Protocol("unused in test".into()))
        }

        async fn check_zombie_bound(
            &self,
            _order_id: &str,
            _target_address: &str,
            _age_ms: u64,
        ) -> Result<(), arkhe_warden::WardenError> {
            Err(arkhe_warden::WardenError::Protocol("unused in test".into()))
        }

        async fn status(&self) -> Result<arkhe_warden::WardenHaltState, arkhe_warden::WardenError> {
            Err(arkhe_warden::WardenError::Protocol("unused in test".into()))
        }

        async fn health(&self) -> Result<arkhe_warden::WardenHaltState, arkhe_warden::WardenError> {
            Err(arkhe_warden::WardenError::Protocol("unused in test".into()))
        }
    }

    Arc::new(GovernedGatewayState::new(
        store,
        TOKEN,
        ACTOR,
        policy_trust,
        reviewer_trust,
        RECEIPT_KEY_ID,
        receipt_signer,
        CHECKPOINT_KEY_ID,
        checkpoint_signer,
        clock,
        effect,
        Arc::new(arkhe_wormgraph::WormGraph::new()),
        Arc::new(AllowAllTestWarden),
    ))
}

fn build_activate_request() -> ActivatePolicyRequest {
    let policy_signer = SigningKey::from_bytes(&[11; 32]);
    let doc = ActivePolicyDocument {
        schema: ACTIVE_POLICY_SCHEMA.into(),
        allowed_intents: vec![WorkIntentType::DraftDocument],
        review_required_intents: vec![],
    };
    let candidate_bytes = doc.to_bytes().unwrap();
    let proposal = Proposal {
        schema: PROPOSAL_SCHEMA.into(),
        proposal_id: "01".repeat(16),
        agent_id: AGENT_ID.into(),
        previous_candidate_digest: None,
        target_kind: TargetKind::Policy,
        candidate_digest: candidate_digest(&candidate_bytes),
        context_digest: format!("blake3:{}", "ab".repeat(32)),
        scope: "engineering".into(),
    };
    let bundle = sign_policy_bundle(
        PolicyPayload {
            policy_id: POLICY_ID.into(),
            statements: serde_json::to_value(&proposal).unwrap(),
        },
        1,
        1,
        "arkhe-founder",
        POLICY_KEY_ID,
        ISSUED_AT,
        EXPIRES_AT,
        &policy_signer,
    );
    ActivatePolicyRequest {
        bundle,
        candidate_bytes_hex: hex::encode(candidate_bytes),
    }
}

fn build_swap_state(dir: &Path) -> (Arc<SolanaSwapGatewayState>, SigningKey) {
    let key_bytes = |seed: u8| -> [u8; 32] {
        let mut out = [seed; 32];
        out[0] = seed.wrapping_add(1);
        out
    };
    let mut covered = BTreeMap::new();
    covered.insert(
        ZEROX_SETTLER_PROGRAM_ID.to_string(),
        CoveredSwapProgramProfile {
            name: "CoveredDirectAmmV1".to_string(),
            discriminator_hex: hex::encode([0xa1u8, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x08]),
            guarantees: vec!["atomic debit <= amountIn and credit >= minAmountOut".to_string()],
        },
    );
    let policy = SolanaSwapPolicy {
        policy_id: "solana-swap-isolation-policy".into(),
        network: "solana-mainnet-beta".into(),
        genesis_hash: Some("5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d".into()),
        taker: base58_encode(&key_bytes(1)),
        taker_input_token_account: base58_encode(&key_bytes(2)),
        authorized_recipient: base58_encode(&key_bytes(3)),
        authorized_destination_token_account: base58_encode(&key_bytes(4)),
        input_mint: base58_encode(&key_bytes(5)),
        output_mint: base58_encode(&key_bytes(6)),
        max_input_asset_debit: "1000000".into(),
        max_sol_ancillary_debit: "50000000".into(),
        max_total_sol_debit: None,
        min_output_net_credit: "0".into(),
        trusted_alt_attester_keys: BTreeMap::new(),
        covered_swap_programs: covered,
        trusted_swap_guard_program: None,
    };

    let test_0x_signer = SigningKey::from_bytes(&[24; 32]);
    let mut trusted_0x_keys = BTreeMap::new();
    trusted_0x_keys.insert(
        TEST_0X_KEY_ID.to_string(),
        test_0x_signer.verifying_key().to_bytes(),
    );

    let store = SqliteSolanaSwapStore::open(dir.join("solana-swap.sqlite")).unwrap();
    let clock = Arc::new(|| SWAP_NOW);
    let state = Arc::new(SolanaSwapGatewayState::new(
        store,
        TOKEN,
        policy,
        trusted_0x_keys,
        "auth-k1",
        SigningKey::from_bytes(&[21; 32]),
        "rcpt-k1",
        SigningKey::from_bytes(&[22; 32]),
        "cp-k1",
        SigningKey::from_bytes(&[23; 32]),
        clock,
    ));
    (state, test_0x_signer)
}

fn build_unique_swap_eval_payload(idx: usize, test_0x_signer: &SigningKey) -> serde_json::Value {
    let req_body = serde_json::to_vec(&json!({ "nonce": idx })).unwrap();
    let body_json = json!({
        "transaction": {
            "instructions": [],
            "nonce": idx
        }
    });
    let body_bytes = serde_json::to_vec(&body_json).unwrap();
    let (req_ev, res_ev) = sign_0x_http_response(
        HttpRequestEvidence {
            method: "POST".into(),
            authority: "api.0x.org".into(),
            path: "/solana/swap-instructions".into(),
            query: Some(format!("?case={idx}")),
            headers: BTreeMap::new(),
            body_base64: base64_encode(&req_body),
        },
        HttpResponseEvidence {
            status: 200,
            headers: BTreeMap::new(),
            body_base64: base64_encode(&body_bytes),
        },
        test_0x_signer,
        TEST_0X_KEY_ID,
        SWAP_CREATED + (idx as i64 % 5),
    )
    .expect("sign 0x http response");
    json!({
        "caseId": format!("bench-swap-{idx}"),
        "provenance": "test-fixture",
        "request": req_ev,
        "response": res_ev,
        "compiledMessageBase64": base64_encode(&[0x80, 1, 0, 0, 0, 0, 0, 0]),
        "addressLookupTables": []
    })
}

fn percentile_ms(samples: &[Duration], p: f64) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut sorted: Vec<f64> = samples.iter().map(|d| d.as_secs_f64() * 1000.0).collect();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let idx = (((sorted.len() as f64) * p).ceil() as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    sorted[idx]
}

#[test]
fn cohosted_route_stays_responsive_during_slow_governed_webhooks() {
    let dir = TestTempDir::new("regression");
    let webhook_url = spawn_delayed_webhook_server(Duration::from_millis(500));
    let governed_state = build_governed_state(dir.path(), webhook_url);

    // Explicitly use a 2-worker Tokio runtime for the Axum server.
    let server_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build 2-worker server runtime");

    let base_url = server_rt.block_on(async {
        let app = Router::new()
            .route("/v1/cohosted/ping", get(|| async { "pong" }))
            .merge(governed_gateway::router(Arc::clone(&governed_state)));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind server");
        let addr = listener.local_addr().expect("server addr");
        tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve");
        });
        format!("http://{addr}")
    });

    // Drive HTTP requests from a separate client runtime so client tasks are never
    // competing for the 2 server worker threads.
    let client_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("build client runtime");

    client_rt.block_on(async {
        let client = reqwest::Client::new();

        // Activate policy allowing Publish.
        let act_res = client
            .post(format!("{base_url}/v1/policies/activate"))
            .header("authorization", format!("Bearer {TOKEN}"))
            .json(&build_activate_request())
            .send()
            .await
            .expect("activate policy");
        assert_eq!(act_res.status(), reqwest::StatusCode::OK);

        // Fire 4 concurrent governed executions, each blocking inside a 500 ms HttpWebhook.
        let mut gov_handles = Vec::new();
        for i in 0..4usize {
            let client = client.clone();
            let url = format!("{base_url}/v1/governed/execute");
            gov_handles.push(tokio::spawn(async move {
                let req = GovernedExecuteRequest {
                    policy_id: POLICY_ID.into(),
                    intent_type: WorkIntentType::DraftDocument,
                    target_hex: format!("{:02x}", i + 1).repeat(32),
                    request_key: format!("slow-webhook-req-{i}"),
                    claimed_created_at: NOW,
                    action_input_hex: hex::encode(format!("payload-{i}")),
                    context_refs_hex: vec![],
                    approval: None,
                };
                let resp = client
                    .post(url)
                    .header("authorization", format!("Bearer {TOKEN}"))
                    .json(&req)
                    .send()
                    .await
                    .expect("governed execute");
                resp.status()
            }));
        }

        // Give the 4 slow governed requests time to enter the handler and acquire/wait on locks.
        tokio::time::sleep(Duration::from_millis(80)).await;

        // Co-hosted non-gateway route must respond in < 50 ms while slow webhooks are in flight.
        let mut max_ping_ms = 0.0f64;
        for _ in 0..10 {
            let t0 = Instant::now();
            let resp = client
                .get(format!("{base_url}/v1/cohosted/ping"))
                .send()
                .await
                .expect("cohosted ping");
            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            assert_eq!(resp.status(), reqwest::StatusCode::OK);
            assert_eq!(resp.text().await.unwrap(), "pong");
            max_ping_ms = max_ping_ms.max(elapsed_ms);
            assert!(
                elapsed_ms < 50.0,
                "co-hosted route starved during slow governed webhooks: {elapsed_ms:.2} ms >= 50 ms"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        eprintln!(
            "[regression] co-hosted /v1/cohosted/ping max latency during 500ms webhooks: {max_ping_ms:.2} ms"
        );

        for h in gov_handles {
            let status = h.await.expect("join governed task");
            assert_eq!(status, reqwest::StatusCode::OK);
        }
    });

    drop(server_rt);
}

#[test]
fn benchmark_cohosted_p99_under_concurrent_gateway_load() {
    let dir = TestTempDir::new("bench");
    // 100 ms webhook delay * 8 governed requests ~= 800 ms sustained gateway lock hold.
    let webhook_url = spawn_delayed_webhook_server(Duration::from_millis(100));
    let governed_state = build_governed_state(dir.path(), webhook_url);
    let (swap_state, test_0x_signer) = build_swap_state(dir.path());

    let server_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build 2-worker server runtime");

    let base_url = server_rt.block_on(async {
        let app = Router::new()
            .route("/v1/cohosted/ping", get(|| async { "pong" }))
            .merge(governed_gateway::router(Arc::clone(&governed_state)))
            .merge(solana_swap_gateway::router(Arc::clone(&swap_state)));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind server");
        let addr = listener.local_addr().expect("server addr");
        tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve");
        });
        format!("http://{addr}")
    });

    let client_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("build client runtime");

    client_rt.block_on(async {
        let client = reqwest::Client::new();

        // Warm up & activate policy.
        let act_res = client
            .post(format!("{base_url}/v1/policies/activate"))
            .header("authorization", format!("Bearer {TOKEN}"))
            .json(&build_activate_request())
            .send()
            .await
            .expect("activate policy");
        assert_eq!(act_res.status(), reqwest::StatusCode::OK);
        let warm = client
            .get(format!("{base_url}/v1/cohosted/ping"))
            .send()
            .await
            .expect("warm ping");
        assert_eq!(warm.status(), reqwest::StatusCode::OK);

        // Launch 16 concurrent swap evaluations + 8 concurrent governed executions.
        let mut swap_handles = Vec::with_capacity(16);
        for i in 0..16usize {
            let client = client.clone();
            let url = format!("{base_url}/v1/solana/swap/evaluate");
            let payload = build_unique_swap_eval_payload(i, &test_0x_signer);
            swap_handles.push(tokio::spawn(async move {
                let t0 = Instant::now();
                let resp = client
                    .post(url)
                    .header("authorization", format!("Bearer {TOKEN}"))
                    .json(&payload)
                    .send()
                    .await
                    .expect("swap evaluate");
                let elapsed = t0.elapsed();
                assert!(
                    resp.status().is_success()
                        || resp.status() == reqwest::StatusCode::FORBIDDEN
                        || resp.status() == reqwest::StatusCode::BAD_REQUEST,
                    "unexpected swap status: {}",
                    resp.status()
                );
                elapsed
            }));
        }

        let mut gov_handles = Vec::with_capacity(8);
        for i in 0..8usize {
            let client = client.clone();
            let url = format!("{base_url}/v1/governed/execute");
            gov_handles.push(tokio::spawn(async move {
                let t0 = Instant::now();
                let req = GovernedExecuteRequest {
                    policy_id: POLICY_ID.into(),
                    intent_type: WorkIntentType::DraftDocument,
                    target_hex: format!("{:02x}", i + 10).repeat(32),
                    request_key: format!("bench-gov-req-{i}"),
                    claimed_created_at: NOW,
                    action_input_hex: hex::encode(format!("bench-payload-{i}")),
                    context_refs_hex: vec![],
                    approval: None,
                };
                let resp = client
                    .post(url)
                    .header("authorization", format!("Bearer {TOKEN}"))
                    .json(&req)
                    .send()
                    .await
                    .expect("governed execute");
                let elapsed = t0.elapsed();
                assert_eq!(resp.status(), reqwest::StatusCode::OK);
                elapsed
            }));
        }

        // Probe co-hosted route continuously while the 16 swap + 8 governed burst runs.
        tokio::time::sleep(Duration::from_millis(30)).await;
        let mut ping_samples = Vec::new();
        for _ in 0..40 {
            let t0 = Instant::now();
            let resp = client
                .get(format!("{base_url}/v1/cohosted/ping"))
                .send()
                .await
                .expect("cohosted ping");
            let elapsed = t0.elapsed();
            assert_eq!(resp.status(), reqwest::StatusCode::OK);
            ping_samples.push(elapsed);
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        let mut swap_samples = Vec::with_capacity(16);
        for h in swap_handles {
            swap_samples.push(h.await.expect("join swap"));
        }
        let mut gov_samples = Vec::with_capacity(8);
        for h in gov_handles {
            gov_samples.push(h.await.expect("join gov"));
        }

        let ping_p50 = percentile_ms(&ping_samples, 0.50);
        let ping_p95 = percentile_ms(&ping_samples, 0.95);
        let ping_p99 = percentile_ms(&ping_samples, 0.99);
        let swap_p99 = percentile_ms(&swap_samples, 0.99);
        let gov_p50 = percentile_ms(&gov_samples, 0.50);
        let gov_p99 = percentile_ms(&gov_samples, 0.99);

        eprintln!(
            "[benchmark] cohosted /v1/cohosted/ping (n={}): p50={ping_p50:.2}ms p95={ping_p95:.2}ms p99={ping_p99:.2}ms",
            ping_samples.len()
        );
        eprintln!(
            "[benchmark] solana swap evaluate (16 concurrent): p99={swap_p99:.2}ms"
        );
        eprintln!(
            "[benchmark] governed execute (8 concurrent, 100ms webhook): p50={gov_p50:.2}ms p99={gov_p99:.2}ms (intra-gateway serialization expected)"
        );

        assert!(
            ping_p99 < 50.0,
            "co-hosted route p99 latency under 16 swap + 8 governed load was {ping_p99:.2}ms (expected < 50ms)"
        );
    });

    drop(server_rt);
}
