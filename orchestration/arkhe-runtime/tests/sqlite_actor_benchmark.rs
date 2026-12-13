#![cfg(feature = "sqlite-activation")]
//! Before/after concurrency benchmark for SQLite writer actors + WAL reader pools.
//!
//! Run with:
//! `cargo test -p arkhe-runtime --no-default-features --features sqlite-activation,sqlite-dispatch --test sqlite_actor_benchmark -- --ignored --nocapture`

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arkhe_kernel::solana_swap_sqlite::SqliteSolanaSwapStore;
use arkhe_runtime::solana_swap_gateway::{router, SolanaSwapGatewayState};
use arkhe_verify_core::rfc9421::{
    base64_encode, sign_0x_http_response, HttpRequestEvidence, HttpResponseEvidence,
};
use arkhe_verify_core::solana_swap::{
    base58_decode_32, base58_encode, canonical_alt_snapshot_bytes, AddressLookupTableSnapshot,
    AltSnapshotAttestation, CoveredSwapProgramProfile, Raw0xAccountMeta, Raw0xInstruction,
    Raw0xSwapPayload, SolanaSwapPolicy,
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::json;

const TOKEN: &str = "bench-solana-swap-token";
const GENESIS: &str = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d";
const TOKEN_PROGRAM_ID: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const TEST_0X_KEY_ID: &str = "0x-bench-key-1";
const TEST_ALT_KEY_ID: &str = "alt-bench-key-1";
const DISC: [u8; 8] = [0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x08];
const FIXED_CREATED: i64 = 1_760_000_000;
const FIXED_NOW: i64 = 1_760_000_020;

struct BenchTempDir {
    path: PathBuf,
}

impl BenchTempDir {
    fn new(prefix: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("arkhe-bench-{prefix}-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self { path: dir }
    }

    fn db_path(&self) -> PathBuf {
        self.path.join("solana-swap-bench.sqlite")
    }
}

impl Drop for BenchTempDir {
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

struct BenchScenario {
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

impl BenchScenario {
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
            policy_id: "arkhe-bench-solana-swap-v1".to_string(),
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
        let snapshot = AddressLookupTableSnapshot {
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
            alt_snapshot: snapshot,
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

    fn build_request_body(&self, nonce: &str) -> serde_json::Value {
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
            "nonce": nonce,
        }))
        .expect("req body");
        let res_body = serde_json::to_vec(&payload).expect("resp body");
        let (request, response) = sign_0x_http_response(
            HttpRequestEvidence {
                method: "POST".to_string(),
                authority: "api.0x.org".to_string(),
                path: "/solana/swap-instructions".to_string(),
                query: Some("?".to_string()),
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
            "caseId": format!("bench-{nonce}"),
            "provenance": "test-fixture",
            "request": request,
            "response": response,
            "compiledMessageBase64": base64_encode(&wire),
            "addressLookupTables": [self.alt_snapshot],
        })
    }
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "manual benchmark: run with -- --ignored --nocapture"]
async fn bench_16_writers_16_readers_solana_swap_gateway() {
    let dir = BenchTempDir::new("16w16r");
    let scenario = Arc::new(BenchScenario::new());
    let store = SqliteSolanaSwapStore::open(&dir.db_path()).expect("open sqlite store");
    let mut zerox_keys = BTreeMap::new();
    zerox_keys.insert(
        TEST_0X_KEY_ID.to_string(),
        scenario.zerox_signer.verifying_key().to_bytes(),
    );
    let state = Arc::new(SolanaSwapGatewayState::new(
        store,
        TOKEN,
        scenario.policy.clone(),
        zerox_keys,
        "auth-key-1",
        SigningKey::from_bytes(&[21; 32]),
        "receipt-key-1",
        SigningKey::from_bytes(&[22; 32]),
        "checkpoint-key-1",
        SigningKey::from_bytes(&[23; 32]),
        Arc::new(|| FIXED_NOW),
    ));

    let app = router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let base_url = format!("http://{addr}");

    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });

    // Warmup: seed 20 receipts so list_receipts has data.
    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(64)
        .build()
        .expect("client");
    for i in 0..20 {
        let body = scenario.build_request_body(&format!("warmup-{i}"));
        let resp = client
            .post(format!("{base_url}/v1/solana/swap/evaluate"))
            .bearer_auth(TOKEN)
            .json(&body)
            .send()
            .await
            .expect("warmup post");
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
    }

    let stop = Arc::new(AtomicBool::new(false));
    let write_ok = Arc::new(AtomicU64::new(0));
    let write_503 = Arc::new(AtomicU64::new(0));
    let nonce_seq = Arc::new(AtomicU64::new(0));

    let duration = Duration::from_secs(3);
    let started = Instant::now();

    // 16 concurrent writers
    let mut writer_handles = Vec::new();
    for _ in 0..16 {
        let client = client.clone();
        let base_url = base_url.clone();
        let scenario = scenario.clone();
        let stop = stop.clone();
        let write_ok = write_ok.clone();
        let write_503 = write_503.clone();
        let nonce_seq = nonce_seq.clone();
        writer_handles.push(tokio::spawn(async move {
            while !stop.load(Ordering::Relaxed) {
                let n = nonce_seq.fetch_add(1, Ordering::Relaxed);
                let body = scenario.build_request_body(&format!("bench-w-{n}"));
                let resp = client
                    .post(format!("{base_url}/v1/solana/swap/evaluate"))
                    .bearer_auth(TOKEN)
                    .json(&body)
                    .send()
                    .await
                    .expect("write post");
                match resp.status() {
                    reqwest::StatusCode::OK => {
                        write_ok.fetch_add(1, Ordering::Relaxed);
                    }
                    reqwest::StatusCode::SERVICE_UNAVAILABLE => {
                        write_503.fetch_add(1, Ordering::Relaxed);
                    }
                    other => panic!("unexpected write status {other}"),
                }
            }
        }));
    }

    // 16 concurrent readers (split across health, metrics, list_receipts)
    let mut reader_handles = Vec::new();
    for r in 0..16 {
        let client = client.clone();
        let base_url = base_url.clone();
        let stop = stop.clone();
        reader_handles.push(tokio::spawn(async move {
            let mut health_ms = Vec::new();
            let mut metrics_ms = Vec::new();
            let mut receipts_ms = Vec::new();
            let mut step = r;
            while !stop.load(Ordering::Relaxed) {
                let kind = step % 3;
                step += 1;
                let t0 = Instant::now();
                let resp = match kind {
                    0 => {
                        client
                            .get(format!("{base_url}/v1/solana/swap/health"))
                            .bearer_auth(TOKEN)
                            .send()
                            .await
                    }
                    1 => {
                        client
                            .get(format!("{base_url}/v1/solana/swap/metrics"))
                            .bearer_auth(TOKEN)
                            .send()
                            .await
                    }
                    _ => {
                        client
                            .get(format!("{base_url}/v1/solana/swap/receipts?limit=50"))
                            .bearer_auth(TOKEN)
                            .send()
                            .await
                    }
                }
                .expect("read get");
                assert_eq!(resp.status(), reqwest::StatusCode::OK);
                let _ = resp.bytes().await.expect("read body");
                let dt = t0.elapsed().as_secs_f64() * 1000.0;
                match kind {
                    0 => health_ms.push(dt),
                    1 => metrics_ms.push(dt),
                    _ => receipts_ms.push(dt),
                }
            }
            (health_ms, metrics_ms, receipts_ms)
        }));
    }

    tokio::time::sleep(duration).await;
    stop.store(true, Ordering::Relaxed);

    for h in writer_handles {
        h.await.expect("writer join");
    }
    let elapsed = started.elapsed().as_secs_f64();

    let mut all_health = Vec::new();
    let mut all_metrics = Vec::new();
    let mut all_receipts = Vec::new();
    for h in reader_handles {
        let (hm, mm, rm) = h.await.expect("reader join");
        all_health.extend(hm);
        all_metrics.extend(mm);
        all_receipts.extend(rm);
    }
    all_health.sort_by(|a, b| a.total_cmp(b));
    all_metrics.sort_by(|a, b| a.total_cmp(b));
    all_receipts.sort_by(|a, b| a.total_cmp(b));

    let total_writes = write_ok.load(Ordering::Relaxed);
    let total_503 = write_503.load(Ordering::Relaxed);

    println!("\n=== SOLANA SWAP GATEWAY BENCHMARK (16 writers + 16 readers, {elapsed:.2}s) ===");
    println!(
        "writes: ok={total_writes} ({:.1} writes/sec), 503={total_503}",
        total_writes as f64 / elapsed
    );
    println!(
        "GET /health        (n={}): p50={:.2}ms  p99={:.2}ms",
        all_health.len(),
        percentile(&all_health, 0.50),
        percentile(&all_health, 0.99)
    );
    println!(
        "GET /metrics       (n={}): p50={:.2}ms  p99={:.2}ms",
        all_metrics.len(),
        percentile(&all_metrics, 0.50),
        percentile(&all_metrics, 0.99)
    );
    println!(
        "GET /list_receipts (n={}): p50={:.2}ms  p99={:.2}ms",
        all_receipts.len(),
        percentile(&all_receipts, 0.50),
        percentile(&all_receipts, 0.99)
    );

    server_handle.abort();
}
