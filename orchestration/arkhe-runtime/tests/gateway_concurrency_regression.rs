#![cfg(all(feature = "sqlite-activation", feature = "sqlite-dispatch"))]
//! Concurrency regression test and mixed-workload benchmark for co-hosted
//! `governed_gateway` and `solana_swap_gateway` on a 2-worker Tokio runtime.
//!
//! Verifies that:
//! 1. Slow outbound HTTP webhooks (500 ms) on `/v1/governed/execute` execute
//!    concurrently without holding `state.core.lock()` or `broker.lock()` and
//!    without starving Tokio worker threads.
//! 2. Co-hosted `/health` and `/v1/governed/checkpoint` stay well under 100 ms
//!    while concurrent slow webhooks and swap evaluations are in flight.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arkhe_core::work::WorkIntentType;
use arkhe_core::Digest32;
use arkhe_governance::activation::{candidate_digest, Proposal, TargetKind, PROPOSAL_SCHEMA};
use arkhe_governance::policy_bundle::{sign_policy_bundle, PolicyPayload, SignedPolicyBundle};
use arkhe_kernel::governed_execution::{ActivePolicyDocument, ACTIVE_POLICY_SCHEMA};
use arkhe_kernel::solana_swap_sqlite::SqliteSolanaSwapStore;
use arkhe_runtime::governed_executor::{
    AllowlistedCapabilitiesConfig, AllowlistedCapabilityEntry, CapabilityTarget,
};
use arkhe_runtime::governed_gateway::{
    build_mounted_router, ActivatePolicyRequest, GovernedExecuteRequest, GovernedMountConfig,
    GovernedSigningKeysConfig, GovernedTrustStoreConfig, KillSwitchToggleRequest, TrustAnchorEntry,
};
use arkhe_runtime::solana_swap_gateway::{router as solana_swap_router, SolanaSwapGatewayState};
use arkhe_verify_core::rfc9421::{
    base64_encode, format_content_digest, sign_0x_http_response, HttpRequestEvidence,
    HttpResponseEvidence,
};
use arkhe_verify_core::solana_swap::{
    base58_encode, canonical_alt_snapshot_bytes, AddressLookupTableSnapshot,
    AltSnapshotAttestation, CoveredSwapProgramProfile, Raw0xAccountMeta, Raw0xInstruction,
    Raw0xSwapPayload, SolanaSwapPolicy,
};
use axum::routing::{get, post};
use axum::{Json, Router};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};

const GOV_TOKEN: &str = "concurrency-gov-token-32bytes";
const GOV_OP_TOKEN: &str = "concurrency-op-token-32bytes";
const SWAP_TOKEN: &str = "concurrency-swap-token-32bytes";
const ACTOR: &str = "concurrency-actor";
const POLICY_ID: &str = "arkhe-concurrency-policy";
const AGENT_ID: &str = "550e8400-e29b-41d4-a716-446655440000";
const POLICY_KEY_ID: &str = "founder-policy-key";
const REVIEWER_KEY_ID: &str = "human-reviewer-key";
const OPERATOR_KEY_ID: &str = "oncall-operator-key";
const RECEIPT_KEY_ID: &str = "kernel-receipt-key";
const CHECKPOINT_KEY_ID: &str = "mmr-checkpoint-key";
const GENESIS: &str = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d";
const TOKEN_PROGRAM_ID: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const TEST_0X_KEY_ID: &str = "0x-bench-key-1";
const TEST_ALT_KEY_ID: &str = "alt-bench-key-1";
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
            std::env::temp_dir().join(format!("arkhe-gw-conc-{prefix}-{}-{n}", std::process::id()));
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

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn policy_signer() -> SigningKey {
    SigningKey::from_bytes(&[11; 32])
}
fn reviewer_signer() -> SigningKey {
    SigningKey::from_bytes(&[22; 32])
}
fn operator_signer() -> SigningKey {
    SigningKey::from_bytes(&[33; 32])
}
fn receipt_signer() -> SigningKey {
    SigningKey::from_bytes(&[44; 32])
}
fn checkpoint_signer() -> SigningKey {
    SigningKey::from_bytes(&[55; 32])
}
fn swap_auth_signer() -> SigningKey {
    SigningKey::from_bytes(&[61; 32])
}
fn swap_receipt_signer() -> SigningKey {
    SigningKey::from_bytes(&[62; 32])
}
fn swap_checkpoint_signer() -> SigningKey {
    SigningKey::from_bytes(&[63; 32])
}
fn swap_0x_signer() -> SigningKey {
    SigningKey::from_bytes(&[64; 32])
}
fn swap_alt_signer() -> SigningKey {
    SigningKey::from_bytes(&[65; 32])
}

fn key_bytes(seed: u8) -> [u8; 32] {
    let mut out = [seed; 32];
    out[0] = seed.wrapping_add(1);
    out
}

fn encode_compact_u16(mut v: u16, out: &mut Vec<u8>) {
    loop {
        let mut elem = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(elem);
            break;
        }
        elem |= 0x80;
        out.push(elem);
    }
}

fn build_wire_v0(
    header: (u8, u8, u8),
    static_keys: &[[u8; 32]],
    instructions: &[(u8, &[u8], &[u8])],
    lookups: &[([u8; 32], &[u8], &[u8])],
) -> Vec<u8> {
    let mut buf = vec![0x80, header.0, header.1, header.2];
    encode_compact_u16(static_keys.len() as u16, &mut buf);
    for k in static_keys {
        buf.extend_from_slice(k);
    }
    buf.extend_from_slice(&[77u8; 32]);
    encode_compact_u16(instructions.len() as u16, &mut buf);
    for (prog, accts, data) in instructions {
        buf.push(*prog);
        encode_compact_u16(accts.len() as u16, &mut buf);
        buf.extend_from_slice(accts);
        encode_compact_u16(data.len() as u16, &mut buf);
        buf.extend_from_slice(data);
    }
    encode_compact_u16(lookups.len() as u16, &mut buf);
    for (alt_key, w, r) in lookups {
        buf.extend_from_slice(alt_key);
        encode_compact_u16(w.len() as u16, &mut buf);
        buf.extend_from_slice(w);
        encode_compact_u16(r.len() as u16, &mut buf);
        buf.extend_from_slice(r);
    }
    buf
}

fn build_policy_bundle(now: i64) -> (SignedPolicyBundle, Vec<u8>) {
    let doc = ActivePolicyDocument {
        schema: ACTIVE_POLICY_SCHEMA.into(),
        allowed_intents: vec![WorkIntentType::DraftDocument],
        review_required_intents: vec![],
    };
    let candidate_bytes = doc.to_bytes().unwrap();
    let proposal = Proposal {
        schema: PROPOSAL_SCHEMA.into(),
        proposal_id: "ab".repeat(16),
        agent_id: AGENT_ID.into(),
        previous_candidate_digest: None,
        target_kind: TargetKind::Policy,
        candidate_digest: candidate_digest(&candidate_bytes),
        context_digest: format!("blake3:{}", "cd".repeat(32)),
        scope: "concurrency-test".into(),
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
        now - 60,
        now + 86_400,
        &policy_signer(),
    );
    (bundle, candidate_bytes)
}

async fn spawn_slow_webhook(delay: Duration) -> String {
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let app = Router::new().route(
                "/hook",
                post(move || async move {
                    tokio::time::sleep(delay).await;
                    "webhook-ok"
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let _ = tx.send(format!("http://{addr}/hook"));
            let _ = axum::serve(listener, app).await;
        });
    });
    rx.await.unwrap()
}

fn write_governed_mount_files(dir: &Path, webhook_url: &str) -> GovernedMountConfig {
    let trust_path = dir.join("trust.json");
    let keys_path = dir.join("keys.json");
    let caps_path = dir.join("caps.json");

    let trust = GovernedTrustStoreConfig {
        policy_trust: vec![TrustAnchorEntry {
            key_id: POLICY_KEY_ID.into(),
            public_key_hex: hex::encode(policy_signer().verifying_key().to_bytes()),
        }],
        reviewer_trust: vec![TrustAnchorEntry {
            key_id: REVIEWER_KEY_ID.into(),
            public_key_hex: hex::encode(reviewer_signer().verifying_key().to_bytes()),
        }],
        contester_trust: vec![],
        corrector_trust: vec![],
        resolver_trust: vec![],
        operator_trust: vec![TrustAnchorEntry {
            key_id: OPERATOR_KEY_ID.into(),
            public_key_hex: hex::encode(operator_signer().verifying_key().to_bytes()),
        }],
        ..Default::default()
    };
    std::fs::write(&trust_path, serde_json::to_vec(&trust).unwrap()).unwrap();

    let keys = GovernedSigningKeysConfig {
        receipt_key_id: RECEIPT_KEY_ID.into(),
        receipt_signing_key_hex: hex::encode(receipt_signer().to_bytes()),
        checkpoint_key_id: CHECKPOINT_KEY_ID.into(),
        checkpoint_signing_key_hex: hex::encode(checkpoint_signer().to_bytes()),
    };
    std::fs::write(&keys_path, serde_json::to_vec(&keys).unwrap()).unwrap();

    let caps = AllowlistedCapabilitiesConfig {
        capabilities: vec![AllowlistedCapabilityEntry {
            intent_type: WorkIntentType::DraftDocument,
            target: CapabilityTarget::HttpWebhook {
                url: webhook_url.into(),
                timeout_ms: 5_000,
                authorization_header: None,
            },
        }],
    };
    std::fs::write(&caps_path, serde_json::to_vec(&caps).unwrap()).unwrap();

    GovernedMountConfig {
        activation_db_path: dir.join("activation.sqlite"),
        dispatch_db_path: dir.join("dispatch.sqlite"),
        trust_store_path: trust_path,
        signing_keys_path: keys_path,
        capabilities_path: Some(caps_path),
        token: GOV_TOKEN.into(),
        actor: ACTOR.into(),
        operator_token: GOV_OP_TOKEN.into(),
        operator_id: "operator:bench".into(),
    }
}

struct SwapFixture {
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
}

impl SwapFixture {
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

        let mut covered = BTreeMap::new();
        covered.insert(
            base58_encode(&swap_program),
            CoveredSwapProgramProfile {
                name: "CoveredDirectAmmV1".to_string(),
                discriminator_hex: hex::encode(DISC),
                guarantees: vec!["atomic debit <= amountIn".to_string()],
            },
        );
        let mut alt_keys = BTreeMap::new();
        alt_keys.insert(
            TEST_ALT_KEY_ID.to_string(),
            hex::encode(swap_alt_signer().verifying_key().to_bytes()),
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
        let addrs = vec![
            base58_encode(&pool_in),
            base58_encode(&pool_out),
            base58_encode(&input_mint),
            base58_encode(&output_mint),
            TOKEN_PROGRAM_ID.to_string(),
        ];
        let key_str = base58_encode(&alt_key);
        let canonical = canonical_alt_snapshot_bytes(
            "solana-mainnet-beta",
            GENESIS,
            &key_str,
            310_000_000,
            u64::MAX,
            &addrs,
        )
        .unwrap();
        let sig = swap_alt_signer().sign(&canonical);
        let alt_snapshot = AddressLookupTableSnapshot {
            key: key_str,
            network: Some("solana-mainnet-beta".to_string()),
            genesis_hash: Some(GENESIS.to_string()),
            slot: Some(310_000_000),
            deactivation_slot: Some(u64::MAX.to_string()),
            addresses: addrs,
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
        }
    }

    fn build_request(&self, idx: usize) -> Value {
        let amount_in = 50_000_000u64 + idx as u64;
        let min_out = 96_000_000u64;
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
            "nonce": format!("bench-{idx}"),
        }))
        .unwrap();
        let res_body = serde_json::to_vec(&payload).unwrap();
        let req_cd = format_content_digest(&req_body);
        let res_cd = format_content_digest(&res_body);
        let mut req_headers = BTreeMap::new();
        req_headers.insert("content-digest".into(), req_cd);
        let req_ev = HttpRequestEvidence {
            method: "POST".into(),
            authority: "api.0x.org".into(),
            path: "/swap/solana/instructions".into(),
            query: None,
            headers: req_headers,
            body_base64: base64_encode(&req_body),
        };
        let res_ev_raw = HttpResponseEvidence {
            status: 200,
            headers: {
                let mut h = BTreeMap::new();
                h.insert("content-digest".into(), res_cd);
                h
            },
            body_base64: base64_encode(&res_body),
        };
        let (req_ev, res_ev) = sign_0x_http_response(
            req_ev,
            res_ev_raw,
            &swap_0x_signer(),
            TEST_0X_KEY_ID,
            FIXED_CREATED,
        )
        .unwrap();

        json!({
            "caseId": format!("bench-swap-{idx}"),
            "provenance": "test-fixture",
            "request": req_ev,
            "response": res_ev,
            "compiledMessageBase64": base64_encode(&wire),
            "addressLookupTables": [self.alt_snapshot],
        })
    }
}

fn percentile_ms(samples: &mut [Duration], pct: f64) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    samples.sort();
    let idx = ((samples.len() - 1) as f64 * pct).round() as usize;
    samples[idx.min(samples.len() - 1)].as_secs_f64() * 1000.0
}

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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_slow_webhooks_do_not_starve_cohosted_health_or_checkpoint() {
    let tmp = TestTempDir::new("nonblocking");
    let webhook_url = spawn_slow_webhook(Duration::from_millis(500)).await;
    let cfg = write_governed_mount_files(tmp.path(), &webhook_url);
    let (_gov_state, gov_router) = build_mounted_router(
        &cfg,
        None,
        Arc::new(arkhe_wormgraph::WormGraph::new()),
        Arc::new(AllowAllTestWarden),
    )
    .unwrap();

    let app = Router::new()
        .route("/health", get(|| async { Json(json!({"status": "ok"})) }))
        .merge(gov_router);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let base = format!("http://{addr}");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();

    // 1. Disengage kill switch & activate policy.
    let ks_resp = client
        .post(format!("{base}/v1/governed/admin/kill-switch/disengage"))
        .header("authorization", format!("Bearer {GOV_OP_TOKEN}"))
        .json(&KillSwitchToggleRequest {
            reason: "enable concurrency regression test".into(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(ks_resp.status(), 200);

    let now = unix_now();
    let (bundle, cand) = build_policy_bundle(now);
    let act_resp = client
        .post(format!("{base}/v1/policies/activate"))
        .header("authorization", format!("Bearer {GOV_TOKEN}"))
        .json(&ActivatePolicyRequest {
            bundle,
            candidate_bytes_hex: hex::encode(&cand),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(act_resp.status(), 200);

    // 2. Launch 4 concurrent 500 ms governed webhook executions on a 2-worker runtime.
    let done = Arc::new(AtomicBool::new(false));
    let done_for_probes = Arc::clone(&done);
    let client_for_probes = client.clone();
    let base_for_probes = base.clone();

    let probe_task = tokio::spawn(async move {
        let mut health_latencies = Vec::new();
        let mut checkpoint_latencies = Vec::new();
        // Wait briefly so webhooks are in-flight.
        tokio::time::sleep(Duration::from_millis(50)).await;
        while !done_for_probes.load(Ordering::SeqCst) {
            let t0 = Instant::now();
            let h = client_for_probes
                .get(format!("{base_for_probes}/health"))
                .send()
                .await
                .unwrap();
            assert_eq!(h.status(), 200);
            health_latencies.push(t0.elapsed());

            let t1 = Instant::now();
            let c = client_for_probes
                .get(format!("{base_for_probes}/v1/governed/checkpoint"))
                .header("authorization", format!("Bearer {GOV_TOKEN}"))
                .send()
                .await
                .unwrap();
            assert_eq!(c.status(), 200);
            checkpoint_latencies.push(t1.elapsed());

            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        (health_latencies, checkpoint_latencies)
    });

    let start_all = Instant::now();
    let mut exec_handles = Vec::new();
    for i in 0..4usize {
        let c = client.clone();
        let b = base.clone();
        exec_handles.push(tokio::spawn(async move {
            let target = Digest32::blake3(b"CONC:TARGET\0", format!("t-{i}").as_bytes()).to_hex();
            let req = GovernedExecuteRequest {
                policy_id: POLICY_ID.into(),
                intent_type: WorkIntentType::DraftDocument,
                target_hex: target,
                action_input_hex: hex::encode(format!("payload-{i}")),
                request_key: format!("conc-req-{i}"),
                claimed_created_at: now,
                approval: None,
                context_refs_hex: vec![],
            };
            let resp = c
                .post(format!("{b}/v1/governed/execute"))
                .header("authorization", format!("Bearer {GOV_TOKEN}"))
                .json(&req)
                .send()
                .await
                .unwrap();
            let status = resp.status();
            let body: Value = resp.json().await.unwrap();
            assert_eq!(status, 200, "exec {i} failed: {body}");
            assert_eq!(body["decision"], "ALLOWED");
        }));
    }

    for h in exec_handles {
        h.await.unwrap();
    }
    let total_exec_elapsed = start_all.elapsed();
    done.store(true, Ordering::SeqCst);

    let (mut health_latencies, mut checkpoint_latencies) = probe_task.await.unwrap();
    assert!(
        !health_latencies.is_empty() && !checkpoint_latencies.is_empty(),
        "expected co-hosted probes to run while webhooks were in flight"
    );

    let health_p99 = percentile_ms(&mut health_latencies, 0.99);
    let checkpoint_p99 = percentile_ms(&mut checkpoint_latencies, 0.99);
    let health_max = health_latencies.last().unwrap().as_secs_f64() * 1000.0;
    let checkpoint_max = checkpoint_latencies.last().unwrap().as_secs_f64() * 1000.0;

    eprintln!(
        "[REGRESSION] 4x500ms webhooks total={:.1}ms | /health samples={} p99={:.2}ms max={:.2}ms | /v1/governed/checkpoint samples={} p99={:.2}ms max={:.2}ms",
        total_exec_elapsed.as_secs_f64() * 1000.0,
        health_latencies.len(),
        health_p99,
        health_max,
        checkpoint_latencies.len(),
        checkpoint_p99,
        checkpoint_max,
    );

    // 4 concurrent 500 ms webhooks must run in parallel (< 1500 ms, vs >= 2000 ms serialized).
    assert!(
        total_exec_elapsed < Duration::from_millis(1500),
        "4 concurrent 500ms webhooks serialized instead of running concurrently: {:?}",
        total_exec_elapsed
    );
    // Co-hosted /health and /v1/governed/checkpoint must stay well under 100 ms.
    assert!(
        health_max < 100.0,
        "/health exceeded 100ms under concurrent slow webhooks: max={health_max:.2}ms"
    );
    assert!(
        checkpoint_max < 100.0,
        "/v1/governed/checkpoint exceeded 100ms under concurrent slow webhooks: max={checkpoint_max:.2}ms"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn benchmark_mixed_concurrent_swaps_and_webhooks() {
    let tmp = TestTempDir::new("benchmark");
    let webhook_url = spawn_slow_webhook(Duration::from_millis(500)).await;
    let cfg = write_governed_mount_files(tmp.path(), &webhook_url);
    let (_gov_state, gov_router) = build_mounted_router(
        &cfg,
        None,
        Arc::new(arkhe_wormgraph::WormGraph::new()),
        Arc::new(AllowAllTestWarden),
    )
    .unwrap();

    let swap_fixture = Arc::new(SwapFixture::new());
    let swap_store = SqliteSolanaSwapStore::open(tmp.path().join("swap.sqlite")).unwrap();
    let mut trusted_0x_keys = BTreeMap::new();
    trusted_0x_keys.insert(
        TEST_0X_KEY_ID.to_string(),
        swap_0x_signer().verifying_key().to_bytes(),
    );
    let swap_clock = Arc::new(AtomicI64::new(FIXED_NOW));
    let swap_state = Arc::new(SolanaSwapGatewayState::new(
        swap_store,
        SWAP_TOKEN,
        swap_fixture.policy.clone(),
        trusted_0x_keys,
        "swap-auth-k1",
        swap_auth_signer(),
        "swap-rcpt-k1",
        swap_receipt_signer(),
        "swap-ckpt-k1",
        swap_checkpoint_signer(),
        Arc::new(move || swap_clock.load(Ordering::SeqCst)),
    ));
    let swap_router = solana_swap_router(swap_state);

    let app = Router::new()
        .route("/health", get(|| async { Json(json!({"status": "ok"})) }))
        .merge(gov_router)
        .merge(swap_router);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let base = format!("http://{addr}");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap();

    // Disengage kill switch & activate policy.
    let ks_resp = client
        .post(format!("{base}/v1/governed/admin/kill-switch/disengage"))
        .header("authorization", format!("Bearer {GOV_OP_TOKEN}"))
        .json(&KillSwitchToggleRequest {
            reason: "enable benchmark".into(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(ks_resp.status(), 200);

    let now = unix_now();
    let (bundle, cand) = build_policy_bundle(now);
    let act_resp = client
        .post(format!("{base}/v1/policies/activate"))
        .header("authorization", format!("Bearer {GOV_TOKEN}"))
        .json(&ActivatePolicyRequest {
            bundle,
            candidate_bytes_hex: hex::encode(&cand),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(act_resp.status(), 200);

    // Pre-build 16 signed swap requests so client CPU doesn't skew server benchmark.
    let swap_requests: Vec<Value> = (0..16).map(|i| swap_fixture.build_request(i)).collect();

    let done = Arc::new(AtomicBool::new(false));
    let done_probe = Arc::clone(&done);
    let probe_client = client.clone();
    let probe_base = base.clone();
    let probe_task = tokio::spawn(async move {
        let mut health_lats = Vec::new();
        let mut ckpt_lats = Vec::new();
        tokio::time::sleep(Duration::from_millis(20)).await;
        while !done_probe.load(Ordering::SeqCst) {
            let t0 = Instant::now();
            let h = probe_client
                .get(format!("{probe_base}/health"))
                .send()
                .await
                .unwrap();
            assert_eq!(h.status(), 200);
            health_lats.push(t0.elapsed());

            let t1 = Instant::now();
            let c = probe_client
                .get(format!("{probe_base}/v1/governed/checkpoint"))
                .header("authorization", format!("Bearer {GOV_TOKEN}"))
                .send()
                .await
                .unwrap();
            assert_eq!(c.status(), 200);
            ckpt_lats.push(t1.elapsed());

            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        (health_lats, ckpt_lats)
    });

    let bench_start = Instant::now();
    let mut swap_handles = Vec::new();
    for (i, payload) in swap_requests.into_iter().enumerate() {
        let c = client.clone();
        let b = base.clone();
        swap_handles.push(tokio::spawn(async move {
            let t0 = Instant::now();
            let resp = c
                .post(format!("{b}/v1/solana/swap/evaluate"))
                .header("authorization", format!("Bearer {SWAP_TOKEN}"))
                .json(&payload)
                .send()
                .await
                .unwrap();
            let status = resp.status();
            let text = resp.text().await.unwrap();
            assert_eq!(status, 200, "swap {i} failed ({status}): {text}");
            t0.elapsed()
        }));
    }

    let mut gov_handles = Vec::new();
    for i in 0..8usize {
        let c = client.clone();
        let b = base.clone();
        gov_handles.push(tokio::spawn(async move {
            let target =
                Digest32::blake3(b"BENCH:GOV:TARGET\0", format!("g-{i}").as_bytes()).to_hex();
            let req = GovernedExecuteRequest {
                policy_id: POLICY_ID.into(),
                intent_type: WorkIntentType::DraftDocument,
                target_hex: target,
                action_input_hex: hex::encode(format!("bench-payload-{i}")),
                request_key: format!("bench-gov-{i}"),
                claimed_created_at: now,
                approval: None,
                context_refs_hex: vec![],
            };
            let t0 = Instant::now();
            let resp = c
                .post(format!("{b}/v1/governed/execute"))
                .header("authorization", format!("Bearer {GOV_TOKEN}"))
                .json(&req)
                .send()
                .await
                .unwrap();
            let status = resp.status();
            let body: Value = resp.json().await.unwrap();
            assert_eq!(status, 200, "gov {i} failed: {body}");
            t0.elapsed()
        }));
    }

    let mut swap_lats = Vec::new();
    for h in swap_handles {
        swap_lats.push(h.await.unwrap());
    }
    let mut gov_lats = Vec::new();
    for h in gov_handles {
        gov_lats.push(h.await.unwrap());
    }
    let total_elapsed = bench_start.elapsed();
    done.store(true, Ordering::SeqCst);

    let (mut health_lats, mut ckpt_lats) = probe_task.await.unwrap();
    let throughput = 24.0 / total_elapsed.as_secs_f64();

    eprintln!(
        "[BENCHMARK] total={:.1}ms throughput={:.2} req/s (16 swaps + 8x500ms webhooks)",
        total_elapsed.as_secs_f64() * 1000.0,
        throughput
    );
    eprintln!(
        "  /health (n={}): p50={:.2}ms p99={:.2}ms",
        health_lats.len(),
        percentile_ms(&mut health_lats, 0.50),
        percentile_ms(&mut health_lats, 0.99),
    );
    eprintln!(
        "  /v1/governed/checkpoint (n={}): p50={:.2}ms p99={:.2}ms",
        ckpt_lats.len(),
        percentile_ms(&mut ckpt_lats, 0.50),
        percentile_ms(&mut ckpt_lats, 0.99),
    );
    eprintln!(
        "  /v1/solana/swap/evaluate (n={}): p50={:.2}ms p99={:.2}ms",
        swap_lats.len(),
        percentile_ms(&mut swap_lats, 0.50),
        percentile_ms(&mut swap_lats, 0.99),
    );
    eprintln!(
        "  /v1/governed/execute (n={}): p50={:.2}ms p99={:.2}ms",
        gov_lats.len(),
        percentile_ms(&mut gov_lats, 0.50),
        percentile_ms(&mut gov_lats, 0.99),
    );
}
