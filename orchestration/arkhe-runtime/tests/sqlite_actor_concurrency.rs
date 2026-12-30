#![cfg(feature = "sqlite-activation")]
//! Concurrency, MMR snapshot consistency, bounded-queue backpressure (503), and
//! graceful shutdown tests for the SQLite writer-actor + WAL reader-pool architecture.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use arkhe_core::work::WorkIntentType;
use arkhe_governance::activation::{candidate_digest, Proposal, TargetKind, PROPOSAL_SCHEMA};
use arkhe_governance::policy_bundle::{sign_policy_bundle, PolicyPayload, TrustStore};
use arkhe_kernel::activation_sqlite::SqliteActivationStore;
use arkhe_kernel::governed_execution::{ActivePolicyDocument, ACTIVE_POLICY_SCHEMA};
use arkhe_kernel::solana_swap_sqlite::SqliteSolanaSwapStore;
use arkhe_runtime::governed_gateway::{
    router as governed_router, ActivatePolicyRequest, GovernedGatewayState,
};
use arkhe_runtime::solana_swap_gateway::{
    router as swap_router, verify_solana_swap_receipt_bundle, SignedSwapMmrCheckpoint,
    SolanaSwapGatewayState, SolanaSwapOfflineBundle,
};
use arkhe_verify_core::rfc9421::{
    base64_encode, sign_0x_http_response, HttpRequestEvidence, HttpResponseEvidence,
};
use arkhe_verify_core::solana_swap::{
    base58_decode_32, base58_encode, canonical_alt_snapshot_bytes, AddressLookupTableSnapshot,
    AltSnapshotAttestation, CoveredSwapProgramProfile, Raw0xAccountMeta, Raw0xInstruction,
    Raw0xSwapPayload, SolanaSwapPolicy,
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};

const SWAP_TOKEN: &str = "concurrency-swap-token";
const GOV_TOKEN: &str = "concurrency-gov-token";
const GENESIS: &str = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d";
const TOKEN_PROGRAM_ID: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const TEST_0X_KEY_ID: &str = "0x-conc-key-1";
const TEST_ALT_KEY_ID: &str = "alt-conc-key-1";
const DISC: [u8; 8] = [0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x08];
const FIXED_CREATED: i64 = 1_760_000_000;
const FIXED_NOW: i64 = 1_760_000_020;

struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    fn new(prefix: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("arkhe-conc-{prefix}-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self { path: dir }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn key_bytes(seed: u8) -> [u8; 32] {
    let mut out = [seed; 32];
    out[0] = seed.wrapping_add(1);
    out
}

fn push_short_u16(out: &mut Vec<u8>, mut val: usize) {
    loop {
        let mut elem = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            elem |= 0x80;
        }
        out.push(elem);
        if val == 0 {
            break;
        }
    }
}

fn build_wire_v0(
    header: (u8, u8, u8),
    static_keys: &[[u8; 32]],
    instructions: &[(u8, &[u8], &[u8])],
    lookups: &[([u8; 32], &[u8], &[u8])],
) -> Vec<u8> {
    let mut out = vec![0x80, header.0, header.1, header.2];
    push_short_u16(&mut out, static_keys.len());
    for k in static_keys {
        out.extend_from_slice(k);
    }
    out.extend_from_slice(&[0x55; 32]);
    push_short_u16(&mut out, instructions.len());
    for (prog, accs, data) in instructions {
        out.push(*prog);
        push_short_u16(&mut out, accs.len());
        out.extend_from_slice(accs);
        push_short_u16(&mut out, data.len());
        out.extend_from_slice(data);
    }
    push_short_u16(&mut out, lookups.len());
    for (table, wr, ro) in lookups {
        out.extend_from_slice(table);
        push_short_u16(&mut out, wr.len());
        out.extend_from_slice(wr);
        push_short_u16(&mut out, ro.len());
        out.extend_from_slice(ro);
    }
    out
}

struct SwapScenario {
    policy: SolanaSwapPolicy,
    alt_snapshot: AddressLookupTableSnapshot,
    taker: [u8; 32],
    taker_in_ata: [u8; 32],
    auth_dest_ata: [u8; 32],
    input_mint: [u8; 32],
    output_mint: [u8; 32],
    swap_program: [u8; 32],
    pool_in: [u8; 32],
    pool_out: [u8; 32],
    alt_key: [u8; 32],
    zerox_signer: SigningKey,
}

impl SwapScenario {
    fn new() -> Self {
        let taker = key_bytes(11);
        let taker_in_ata = key_bytes(12);
        let auth_recipient = key_bytes(13);
        let auth_dest_ata = key_bytes(14);
        let input_mint = key_bytes(21);
        let output_mint = key_bytes(22);
        let swap_program = key_bytes(31);
        let pool_in = key_bytes(41);
        let pool_out = key_bytes(42);
        let alt_key = key_bytes(51);
        let alt_signer = SigningKey::from_bytes(&[25; 32]);
        let zerox_signer = SigningKey::from_bytes(&[24; 32]);

        let mut covered = BTreeMap::new();
        covered.insert(
            base58_encode(&swap_program),
            CoveredSwapProgramProfile {
                name: "CoveredDirectAmmV1".to_string(),
                discriminator_hex: hex::encode(DISC),
                guarantees: vec!["atomic debit <= amountIn and credit >= minAmountOut".to_string()],
            },
        );
        let mut alt_keys = BTreeMap::new();
        alt_keys.insert(
            TEST_ALT_KEY_ID.to_string(),
            hex::encode(alt_signer.verifying_key().to_bytes()),
        );

        let policy = SolanaSwapPolicy {
            policy_id: "arkhe-conc-solana-swap-v1".to_string(),
            network: "solana-mainnet-beta".to_string(),
            genesis_hash: Some(GENESIS.to_string()),
            taker: base58_encode(&taker),
            taker_input_token_account: base58_encode(&taker_in_ata),
            authorized_recipient: base58_encode(&auth_recipient),
            authorized_destination_token_account: base58_encode(&auth_dest_ata),
            input_mint: base58_encode(&input_mint),
            output_mint: base58_encode(&output_mint),
            max_input_asset_debit: "100000000".to_string(),
            max_sol_ancillary_debit: "3000000".to_string(),
            max_total_sol_debit: None,
            min_output_net_credit: "95000000".to_string(),
            trusted_alt_attester_keys: alt_keys,
            covered_swap_programs: covered,
            trusted_swap_guard_program: None,
        };

        let addresses = vec![
            base58_encode(&pool_in),
            base58_encode(&pool_out),
            base58_encode(&input_mint),
            base58_encode(&output_mint),
            TOKEN_PROGRAM_ID.to_string(),
        ];
        let key_str = base58_encode(&alt_key);
        let slot = 310_000_000u64;
        let deact = u64::MAX;
        let canonical = canonical_alt_snapshot_bytes(
            "solana-mainnet-beta",
            GENESIS,
            &key_str,
            slot,
            deact,
            &addresses,
        )
        .expect("canonical alt");
        let sig = alt_signer.sign(&canonical);
        let alt_snapshot = AddressLookupTableSnapshot {
            key: key_str,
            network: Some("solana-mainnet-beta".to_string()),
            genesis_hash: Some(GENESIS.to_string()),
            slot: Some(slot),
            deactivation_slot: Some(deact.to_string()),
            addresses,
            attestation: Some(AltSnapshotAttestation {
                key_id: TEST_ALT_KEY_ID.to_string(),
                signature_hex: hex::encode(sig.to_bytes()),
            }),
        };

        Self {
            policy,
            alt_snapshot,
            taker,
            taker_in_ata,
            auth_dest_ata,
            input_mint,
            output_mint,
            swap_program,
            pool_in,
            pool_out,
            alt_key,
            zerox_signer,
        }
    }

    fn make_state(
        &self,
        db_path: &std::path::Path,
        queue_capacity: usize,
    ) -> Arc<SolanaSwapGatewayState> {
        let store = SqliteSolanaSwapStore::open(db_path).expect("open swap sqlite");
        let mut trusted_0x = BTreeMap::new();
        trusted_0x.insert(
            TEST_0X_KEY_ID.to_string(),
            self.zerox_signer.verifying_key().to_bytes(),
        );
        let clock: Arc<dyn Fn() -> i64 + Send + Sync> = Arc::new(|| FIXED_NOW);
        Arc::new(SolanaSwapGatewayState::new_with_queue_capacity(
            store,
            SWAP_TOKEN,
            self.policy.clone(),
            trusted_0x,
            "auth-conc-1",
            SigningKey::from_bytes(&[31; 32]),
            "rcpt-conc-1",
            SigningKey::from_bytes(&[32; 32]),
            "ckpt-conc-1",
            SigningKey::from_bytes(&[33; 32]),
            clock,
            queue_capacity,
        ))
    }

    fn build_request(&self, unique_seq: u64) -> Value {
        let amount_in: u64 = 100_000_000;
        let min_out: u64 = 96_000_000;
        let mut swap_data = Vec::new();
        swap_data.extend_from_slice(&DISC);
        swap_data.extend_from_slice(&amount_in.to_le_bytes());
        swap_data.extend_from_slice(&min_out.to_le_bytes());

        let wire = build_wire_v0(
            (1, 0, 1),
            &[
                self.taker,
                self.taker_in_ata,
                self.auth_dest_ata,
                self.swap_program,
            ],
            &[(3, &[0, 1, 2, 6, 7, 4, 5, 8], &swap_data)],
            &[(self.alt_key, &[0, 1], &[2, 3, 4])],
        );

        let payload = Raw0xSwapPayload {
            network: Some("solana-mainnet-beta".to_string()),
            genesis_hash: Some(GENESIS.to_string()),
            address_lookup_table_addresses: vec![base58_encode(&self.alt_key)],
            instructions: vec![Raw0xInstruction {
                program_id: base58_encode(&self.swap_program),
                accounts: vec![
                    Raw0xAccountMeta {
                        pubkey: base58_encode(&self.taker),
                        is_signer: true,
                        is_writable: true,
                    },
                    Raw0xAccountMeta {
                        pubkey: base58_encode(&self.taker_in_ata),
                        is_signer: false,
                        is_writable: true,
                    },
                    Raw0xAccountMeta {
                        pubkey: base58_encode(&self.auth_dest_ata),
                        is_signer: false,
                        is_writable: true,
                    },
                    Raw0xAccountMeta {
                        pubkey: base58_encode(&self.input_mint),
                        is_signer: false,
                        is_writable: false,
                    },
                    Raw0xAccountMeta {
                        pubkey: base58_encode(&self.output_mint),
                        is_signer: false,
                        is_writable: false,
                    },
                    Raw0xAccountMeta {
                        pubkey: base58_encode(&self.pool_in),
                        is_signer: false,
                        is_writable: true,
                    },
                    Raw0xAccountMeta {
                        pubkey: base58_encode(&self.pool_out),
                        is_signer: false,
                        is_writable: true,
                    },
                    Raw0xAccountMeta {
                        pubkey: TOKEN_PROGRAM_ID.to_string(),
                        is_signer: false,
                        is_writable: false,
                    },
                ],
                data: base64_encode(&swap_data),
            }],
        };

        let req_body = serde_json::to_vec(&json!({
            "token_in": base58_encode(&self.input_mint),
            "token_out": base58_encode(&self.output_mint),
            "amount_in": amount_in,
            "taker": base58_encode(&self.taker),
            "nonce": format!("conc-{unique_seq}"),
        }))
        .expect("req body");
        let res_body = serde_json::to_vec(&payload).expect("resp body");
        let (request, response) = sign_0x_http_response(
            HttpRequestEvidence {
                method: "POST".to_string(),
                authority: "api.0x.org".to_string(),
                path: "/solana/swap-instructions".to_string(),
                query: Some(format!("?seq={unique_seq}")),
                headers: BTreeMap::new(),
                body_base64: base64_encode(&req_body),
            },
            HttpResponseEvidence {
                status: 200,
                headers: BTreeMap::new(),
                body_base64: base64_encode(&res_body),
            },
            &self.zerox_signer,
            TEST_0X_KEY_ID,
            FIXED_CREATED,
        )
        .expect("sign 0x");

        let _ = base58_decode_32(TOKEN_PROGRAM_ID).expect("token program");
        json!({
            "caseId": format!("conc-{unique_seq}"),
            "provenance": "test-fixture",
            "request": request,
            "response": response,
            "compiledMessageBase64": base64_encode(&wire),
            "addressLookupTables": [self.alt_snapshot],
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_solana_swap_concurrent_readers_no_snapshot_skew_and_valid_mmr_proofs() {
    let dir = TestTempDir::new("mmr-consistency");
    let scenario = Arc::new(SwapScenario::new());
    let state = scenario.make_state(&dir.file("swap.sqlite"), 256);
    let auth_vk = state.auth_signer.verifying_key();
    let receipt_vk = state.receipt_signer.verifying_key();
    let checkpoint_vk = state.checkpoint_signer.verifying_key();

    let app = swap_router(Arc::clone(&state));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(32)
        .build()
        .unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let published_ids = Arc::new(tokio::sync::RwLock::new(Vec::<String>::new()));
    let seq = Arc::new(AtomicU64::new(1));
    let bundles_verified = Arc::new(AtomicU64::new(0));
    let checkpoints_verified = Arc::new(AtomicU64::new(0));

    // 8 concurrent writers inserting signed receipts continuously.
    let mut writer_tasks = Vec::new();
    for _ in 0..8 {
        let c = client.clone();
        let url = format!("{base_url}/v1/solana/swap/evaluate");
        let sc = Arc::clone(&scenario);
        let ids = Arc::clone(&published_ids);
        let sq = Arc::clone(&seq);
        writer_tasks.push(tokio::spawn(async move {
            for _ in 0..8 {
                let n = sq.fetch_add(1, Ordering::Relaxed);
                let payload = sc.build_request(n);
                let resp = c
                    .post(&url)
                    .header("authorization", format!("Bearer {SWAP_TOKEN}"))
                    .json(&payload)
                    .send()
                    .await
                    .expect("evaluate request");
                assert_eq!(resp.status().as_u16(), 200, "writer evaluate must succeed");
                let body: Value = resp.json().await.expect("parse evaluate response");
                let receipt_id = body["receiptId"].as_str().expect("receiptId").to_string();
                ids.write().await.push(receipt_id);
            }
        }));
    }

    // 8 concurrent readers pounding get_receipt_bundle and get_checkpoint while writers commit.
    let mut reader_tasks = Vec::new();
    for worker_idx in 0..8 {
        let c = client.clone();
        let base = base_url.clone();
        let ids = Arc::clone(&published_ids);
        let stop_flag = Arc::clone(&stop);
        let bv = Arc::clone(&bundles_verified);
        let cv = Arc::clone(&checkpoints_verified);
        reader_tasks.push(tokio::spawn(async move {
            let mut last_leaf_count = 0u64;
            while !stop_flag.load(Ordering::Relaxed) {
                if worker_idx % 2 == 0 {
                    let latest_id = {
                        let guard = ids.read().await;
                        guard.last().cloned()
                    };
                    if let Some(id) = latest_id {
                        let resp = c
                            .get(format!("{base}/v1/solana/swap/receipts/{id}/bundle"))
                            .header("authorization", format!("Bearer {SWAP_TOKEN}"))
                            .send()
                            .await
                            .expect("bundle request");
                        assert_eq!(
                            resp.status().as_u16(),
                            200,
                            "bundle for committed receipt {id} must never fail with missing leaf / snapshot skew"
                        );
                        let bundle: SolanaSwapOfflineBundle =
                            resp.json().await.expect("decode offline bundle");
                        verify_solana_swap_receipt_bundle(
                            &bundle,
                            &auth_vk,
                            &receipt_vk,
                            &checkpoint_vk,
                        )
                        .expect("bundle MMR inclusion proof and signatures must verify offline");
                        bv.fetch_add(1, Ordering::Relaxed);
                    } else {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                } else {
                    let resp = c
                        .get(format!("{base}/v1/solana/swap/checkpoint"))
                        .header("authorization", format!("Bearer {SWAP_TOKEN}"))
                        .send()
                        .await
                        .expect("checkpoint request");
                    if resp.status().as_u16() == 200 {
                        let cp: SignedSwapMmrCheckpoint =
                            resp.json().await.expect("decode checkpoint");
                        let lc = cp.payload.leaf_count;
                        assert!(
                            lc >= last_leaf_count,
                            "checkpoint leaf_count must be monotonic: {lc} < {last_leaf_count}"
                        );
                        last_leaf_count = lc;
                        cv.fetch_add(1, Ordering::Relaxed);
                    } else {
                        assert_eq!(resp.status().as_u16(), 404);
                    }
                }
            }
        }));
    }

    for wt in writer_tasks {
        wt.await.unwrap();
    }
    stop.store(true, Ordering::Relaxed);
    for rt in reader_tasks {
        rt.await.unwrap();
    }

    assert_eq!(published_ids.read().await.len(), 64);
    assert!(
        bundles_verified.load(Ordering::Relaxed) > 0,
        "at least one concurrent bundle proof must have been verified during active writes"
    );
    assert!(
        checkpoints_verified.load(Ordering::Relaxed) > 0,
        "at least one concurrent checkpoint must have been verified during active writes"
    );

    server.abort();
    state.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_solana_swap_writer_queue_backpressure_returns_503() {
    let dir = TestTempDir::new("backpressure");
    let scenario = Arc::new(SwapScenario::new());
    // Intentionally tiny bounded queue capacity = 1 to trigger backpressure under burst load.
    let state = scenario.make_state(&dir.file("swap-bp.sqlite"), 1);
    let app = swap_router(Arc::clone(&state));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}/v1/solana/swap/evaluate");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(64)
        .build()
        .unwrap();
    let mut tasks = Vec::new();
    for i in 1..=48u64 {
        let c = client.clone();
        let u = url.clone();
        let payload = scenario.build_request(i);
        tasks.push(tokio::spawn(async move {
            let resp = c
                .post(&u)
                .header("authorization", format!("Bearer {SWAP_TOKEN}"))
                .json(&payload)
                .send()
                .await
                .expect("send evaluate");
            let status = resp.status().as_u16();
            let body: Value = resp.json().await.expect("parse json");
            (status, body)
        }));
    }

    let mut ok_count = 0usize;
    let mut overloaded_503 = 0usize;
    for t in tasks {
        let (status, body) = t.await.unwrap();
        match status {
            200 => ok_count += 1,
            503 => {
                overloaded_503 += 1;
                let code = body["code"].as_str().unwrap_or("");
                assert!(
                    matches!(
                        code,
                        "SWAP_WRITER_OVERLOADED"
                            | "SWAP_REPLAY_STORE_ERROR"
                            | "SWAP_AUTHORIZATION_PERSIST_FAILED"
                            | "SWAP_RECEIPT_COMMIT_FAILED"
                            | "SWAP_RECEIPT_PERSIST_FAILED"
                    ),
                    "unexpected 503 error code: {code}"
                );
            }
            other => panic!("expected 200 or 503 under burst overload, got {other}: {body}"),
        }
    }
    assert!(ok_count > 0, "some requests must succeed");
    assert!(
        overloaded_503 > 0,
        "burst of 48 concurrent writes against queue_capacity=1 must trigger 503 backpressure"
    );

    // After the burst drains, a fresh request must succeed cleanly with 200 OK.
    let after = client
        .post(&url)
        .header("authorization", format!("Bearer {SWAP_TOKEN}"))
        .json(&scenario.build_request(999))
        .send()
        .await
        .expect("post-burst request");
    assert_eq!(after.status().as_u16(), 200);

    server.abort();
    state.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_solana_swap_graceful_shutdown_drains_and_rejects_post_shutdown() {
    let dir = TestTempDir::new("shutdown-swap");
    let scenario = SwapScenario::new();
    let state = scenario.make_state(&dir.file("swap-sd.sqlite"), 64);
    let app = swap_router(Arc::clone(&state));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{base_url}/v1/solana/swap/evaluate"))
        .header("authorization", format!("Bearer {SWAP_TOKEN}"))
        .json(&scenario.build_request(1))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);

    // Gracefully shut down the writer actor; joins OS thread cleanly without hanging.
    state.shutdown().await;

    // Post-shutdown write must fail cleanly with 503 (never panic).
    let post = client
        .post(format!("{base_url}/v1/solana/swap/evaluate"))
        .header("authorization", format!("Bearer {SWAP_TOKEN}"))
        .json(&scenario.build_request(2))
        .send()
        .await
        .unwrap();
    assert_eq!(post.status().as_u16(), 503);

    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_governed_gateway_concurrent_checkpoints_wal_readers_and_graceful_shutdown() {
    let dir = TestTempDir::new("governed-conc");
    let db_path = dir.file("activation.sqlite");
    let store = SqliteActivationStore::open(&db_path, 5_000).expect("open activation store");

    let policy_signer = SigningKey::from_bytes(&[41; 32]);
    let mut policy_trust = TrustStore::new();
    policy_trust
        .insert_signing("policy-k1", &policy_signer)
        .unwrap();
    let reviewer_trust = TrustStore::new();
    let clock: Arc<dyn Fn() -> i64 + Send + Sync> = Arc::new(|| 1_795_270_000);
    let effect: Arc<
        dyn Fn(&arkhe_core::work::WorkIntent, &[u8]) -> Result<Vec<u8>, String> + Send + Sync,
    > = Arc::new(|_, input| Ok(input.to_vec()));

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

    let state = Arc::new(GovernedGatewayState::new(
        store,
        GOV_TOKEN,
        "conc-actor",
        policy_trust,
        reviewer_trust,
        "rcpt-k1",
        SigningKey::from_bytes(&[42; 32]),
        "ckpt-k1",
        SigningKey::from_bytes(&[43; 32]),
        clock,
        effect,
        Arc::new(arkhe_wormgraph::WormGraph::new()),
        Arc::new(AllowAllTestWarden),
    ));

    let app = governed_router(Arc::clone(&state));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // Activate version 1 of a policy bundle so MMR has an ActivationEvent leaf.
    let doc = ActivePolicyDocument {
        schema: ACTIVE_POLICY_SCHEMA.into(),
        allowed_intents: vec![WorkIntentType::DraftDocument],
        review_required_intents: vec![],
    };
    let candidate_bytes = doc.to_bytes().unwrap();
    let proposal = Proposal {
        schema: PROPOSAL_SCHEMA.into(),
        proposal_id: "01".repeat(16),
        agent_id: "550e8400-e29b-41d4-a716-446655440000".into(),
        previous_candidate_digest: None,
        target_kind: TargetKind::Policy,
        candidate_digest: candidate_digest(&candidate_bytes),
        context_digest: format!("blake3:{}", "ab".repeat(32)),
        scope: "engineering".into(),
    };
    let bundle = sign_policy_bundle(
        PolicyPayload {
            policy_id: "conc-policy".into(),
            statements: serde_json::to_value(&proposal).unwrap(),
        },
        1,
        1,
        "arkhe-founder",
        "policy-k1",
        1_795_132_800,
        1_797_724_800,
        &policy_signer,
    );

    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(32)
        .build()
        .unwrap();
    let act_resp = client
        .post(format!("{base_url}/v1/policies/activate"))
        .header("authorization", format!("Bearer {GOV_TOKEN}"))
        .json(&ActivatePolicyRequest {
            bundle,
            candidate_bytes_hex: hex::encode(&candidate_bytes),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(act_resp.status().as_u16(), 200);

    // 16 concurrent readers hitting GET /v1/governed/checkpoint in parallel via lock-free RwLock<MmrLog>.
    let mut tasks = Vec::new();
    for _ in 0..16 {
        let c = client.clone();
        let u = format!("{base_url}/v1/governed/checkpoint");
        tasks.push(tokio::spawn(async move {
            for _ in 0..10 {
                let r = c
                    .get(&u)
                    .header("authorization", format!("Bearer {GOV_TOKEN}"))
                    .send()
                    .await
                    .expect("checkpoint");
                assert_eq!(r.status().as_u16(), 200);
                let body: Value = r.json().await.unwrap();
                assert!(body["leaf_count"].as_u64().unwrap_or(0) >= 1);
            }
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }

    // Verify WAL read-only pool works concurrently without blocking writer.
    assert_eq!(state.pending_mirror_count().unwrap(), 0);
    assert!(!state.is_review_approval_consumed("nonexistent").unwrap());

    // Graceful shutdown drains writer actor and joins OS thread cleanly.
    state.shutdown().await;
    server.abort();
}

fn wal_path_for(db_path: &std::path::Path) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push("-wal");
    PathBuf::from(os)
}

fn assert_wal_truncated(db_path: &std::path::Path, label: &str) {
    let wal = wal_path_for(db_path);
    if wal.exists() {
        let len = std::fs::metadata(&wal)
            .unwrap_or_else(|e| panic!("stat {label} wal {}: {e}", wal.display()))
            .len();
        assert_eq!(
            len,
            0,
            "{label} WAL file {} should be truncated to 0 bytes after shutdown/drop, got {len}",
            wal.display()
        );
    }
}

async fn spawn_router(
    app: axum::Router,
) -> (
    String,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await;
    });
    (format!("http://{addr}"), tx, server)
}

fn make_governed_state_and_bundle(
    db_path: &std::path::Path,
    policy_id: &str,
) -> (Arc<GovernedGatewayState>, ActivatePolicyRequest) {
    let store = SqliteActivationStore::open(db_path, 5_000).expect("open governed sqlite");
    let policy_signer = SigningKey::from_bytes(&[71; 32]);
    let mut policy_trust = TrustStore::new();
    policy_trust
        .insert("policy-k1", policy_signer.verifying_key().to_bytes())
        .unwrap();
    let reviewer_trust = TrustStore::new();
    let receipt_signer = SigningKey::from_bytes(&[72; 32]);
    let checkpoint_signer = SigningKey::from_bytes(&[73; 32]);
    let clock: Arc<dyn Fn() -> i64 + Send + Sync> = Arc::new(|| 1_796_000_000i64);
    let effect: Arc<
        dyn Fn(&arkhe_core::work::WorkIntent, &[u8]) -> Result<Vec<u8>, String> + Send + Sync,
    > = Arc::new(|_intent, _input| Ok(b"ok".to_vec()));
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

    let state = Arc::new(GovernedGatewayState::new(
        store,
        GOV_TOKEN,
        "shutdown-actor",
        policy_trust,
        reviewer_trust,
        "rcpt-k1",
        receipt_signer,
        "ckpt-k1",
        checkpoint_signer,
        clock,
        effect,
        Arc::new(arkhe_wormgraph::WormGraph::new()),
        Arc::new(AllowAllTestWarden),
    ));

    let doc = ActivePolicyDocument {
        schema: ACTIVE_POLICY_SCHEMA.into(),
        allowed_intents: vec![WorkIntentType::DraftDocument],
        review_required_intents: vec![],
    };
    let candidate_bytes = doc.to_bytes().unwrap();
    let proposal = Proposal {
        schema: PROPOSAL_SCHEMA.into(),
        proposal_id: "02".repeat(16),
        agent_id: "550e8400-e29b-41d4-a716-446655440000".into(),
        previous_candidate_digest: None,
        target_kind: TargetKind::Policy,
        candidate_digest: candidate_digest(&candidate_bytes),
        context_digest: format!("blake3:{}", "cd".repeat(32)),
        scope: "engineering".into(),
    };
    let bundle = sign_policy_bundle(
        PolicyPayload {
            policy_id: policy_id.into(),
            statements: serde_json::to_value(&proposal).unwrap(),
        },
        1,
        1,
        "arkhe-founder",
        "policy-k1",
        1_795_132_800,
        1_797_724_800,
        &policy_signer,
    );
    let req = ActivatePolicyRequest {
        bundle,
        candidate_bytes_hex: hex::encode(&candidate_bytes),
    };
    (state, req)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn graceful_shutdown_drains_writes_closes_readers_and_truncates_wal_for_both_gateways() {
    let dir = TestTempDir::new("shutdown-wal-truncate");

    // --- 1. GovernedGatewayState ---
    let gov_db = dir.file("governed-shutdown.sqlite");
    let (gov_state, activate_req) = make_governed_state_and_bundle(&gov_db, "shutdown-policy");
    let (gov_url, gov_stop, gov_server) =
        spawn_router(governed_router(Arc::clone(&gov_state))).await;

    let client = reqwest::Client::new();
    let act_resp = client
        .post(format!("{gov_url}/v1/policies/activate"))
        .header("authorization", format!("Bearer {GOV_TOKEN}"))
        .json(&activate_req)
        .send()
        .await
        .expect("activate policy");
    assert_eq!(act_resp.status().as_u16(), 200);

    // Open pooled read-only SQLite connections before shutdown.
    assert_eq!(gov_state.pending_mirror_count().unwrap(), 0);
    assert!(!gov_state.is_review_approval_consumed("missing-id").unwrap());

    let _ = gov_stop.send(());
    let _ = gov_server.await;

    // Graceful shutdown must close readers before checkpointing & truncating WAL,
    // and must be idempotent when called more than once.
    gov_state.shutdown().await;
    gov_state.shutdown().await;

    // Reader pool must reject further queries after shutdown.
    assert!(
        gov_state.pending_mirror_count().is_err(),
        "governed reader pool must be closed after shutdown"
    );
    assert_wal_truncated(&gov_db, "governed");

    // Reopen and verify all writes were durably persisted.
    let reopened_gov = SqliteActivationStore::open(&gov_db, 5_000).expect("reopen governed db");
    assert!(
        reopened_gov
            .load_active_bundle("shutdown-policy")
            .expect("load active bundle")
            .is_some(),
        "activated policy must persist after governed shutdown"
    );
    drop(reopened_gov);

    // --- 2. SolanaSwapGatewayState ---
    let swap_db = dir.file("swap-shutdown.sqlite");
    let scenario = SwapScenario::new();
    let swap_state = scenario.make_state(&swap_db, 32);
    let (swap_url, swap_stop, swap_server) =
        spawn_router(swap_router(Arc::clone(&swap_state))).await;

    // Enqueue 4 swap writes concurrently.
    let mut write_tasks = Vec::new();
    for seq in 1..=4u64 {
        let c = client.clone();
        let u = format!("{swap_url}/v1/solana/swap/evaluate");
        let body = scenario.build_request(seq);
        write_tasks.push(tokio::spawn(async move {
            let r = c
                .post(&u)
                .header("authorization", format!("Bearer {SWAP_TOKEN}"))
                .json(&body)
                .send()
                .await
                .expect("swap evaluate");
            assert_eq!(r.status().as_u16(), 200);
        }));
    }
    for t in write_tasks {
        t.await.unwrap();
    }

    // Open pooled read-only SQLite connections via read endpoint before shutdown.
    let list_resp = client
        .get(format!("{swap_url}/v1/solana/swap/receipts?limit=10"))
        .header("authorization", format!("Bearer {SWAP_TOKEN}"))
        .send()
        .await
        .expect("list receipts");
    assert_eq!(list_resp.status().as_u16(), 200);

    let _ = swap_stop.send(());
    let _ = swap_server.await;

    // Graceful shutdown must drain writes, close readers, truncate WAL, and be idempotent.
    swap_state.shutdown().await;
    swap_state.shutdown().await;

    assert_wal_truncated(&swap_db, "solana-swap");

    let reopened_swap = SqliteSolanaSwapStore::open(&swap_db).expect("reopen swap db");
    let receipts = reopened_swap.list_receipts(20, 0).expect("list receipts");
    assert_eq!(
        receipts.len(),
        4,
        "all 4 swap receipts must persist after shutdown"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn drop_without_shutdown_flushes_writes_and_truncates_wal_for_both_gateways() {
    let dir = TestTempDir::new("drop-safety");

    // --- 1. GovernedGatewayState dropped without calling shutdown().await ---
    let gov_db = dir.file("governed-drop.sqlite");
    {
        let client = reqwest::Client::new();
        let (gov_state, activate_req) = make_governed_state_and_bundle(&gov_db, "drop-policy");
        let (gov_url, gov_stop, gov_server) =
            spawn_router(governed_router(Arc::clone(&gov_state))).await;

        let act_resp = client
            .post(format!("{gov_url}/v1/policies/activate"))
            .header("authorization", format!("Bearer {GOV_TOKEN}"))
            .json(&activate_req)
            .send()
            .await
            .expect("activate policy");
        assert_eq!(act_resp.status().as_u16(), 200);

        // Open pooled readers so Drop must close readers before writer truncates WAL.
        assert_eq!(gov_state.pending_mirror_count().unwrap(), 0);

        drop(client);
        let _ = gov_stop.send(());
        let _ = gov_server.await;
        // Prove this is the sole remaining Arc and drop GovernedGatewayState directly
        // without calling shutdown().await.
        let owned = Arc::try_unwrap(gov_state)
            .ok()
            .expect("no lingering Arc refs to GovernedGatewayState");
        drop(owned);
    }

    assert_wal_truncated(&gov_db, "governed-drop");
    let reopened_gov = SqliteActivationStore::open(&gov_db, 5_000).expect("reopen governed db");
    assert!(
        reopened_gov
            .load_active_bundle("drop-policy")
            .expect("load active bundle")
            .is_some(),
        "activated policy must persist when GovernedGatewayState is dropped without shutdown().await"
    );
    drop(reopened_gov);

    // --- 2. SolanaSwapGatewayState dropped without calling shutdown().await ---
    let swap_db = dir.file("swap-drop.sqlite");
    {
        let client = reqwest::Client::new();
        let scenario = SwapScenario::new();
        let swap_state = scenario.make_state(&swap_db, 32);
        let (swap_url, swap_stop, swap_server) =
            spawn_router(swap_router(Arc::clone(&swap_state))).await;

        for seq in 1..=3u64 {
            let r = client
                .post(format!("{swap_url}/v1/solana/swap/evaluate"))
                .header("authorization", format!("Bearer {SWAP_TOKEN}"))
                .json(&scenario.build_request(seq))
                .send()
                .await
                .expect("swap evaluate");
            assert_eq!(r.status().as_u16(), 200);
        }

        // Open pooled readers before Drop.
        let list_resp = client
            .get(format!("{swap_url}/v1/solana/swap/receipts?limit=10"))
            .header("authorization", format!("Bearer {SWAP_TOKEN}"))
            .send()
            .await
            .expect("list receipts");
        assert_eq!(list_resp.status().as_u16(), 200);

        drop(client);
        let _ = swap_stop.send(());
        let _ = swap_server.await;
        // Prove this is the sole remaining Arc and drop SolanaSwapGatewayState directly
        // without calling shutdown().await.
        let owned = Arc::try_unwrap(swap_state)
            .ok()
            .expect("no lingering Arc refs to SolanaSwapGatewayState");
        drop(owned);
    }

    assert_wal_truncated(&swap_db, "solana-swap-drop");
    let reopened_swap = SqliteSolanaSwapStore::open(&swap_db).expect("reopen swap db");
    let receipts = reopened_swap.list_receipts(20, 0).expect("list receipts");
    assert_eq!(
        receipts.len(),
        3,
        "all 3 swap receipts must persist when SolanaSwapGatewayState is dropped without shutdown().await"
    );
}
