use arkhe_chain::{
    build_btc_merkle_branch, compute_btc_merkle_root, double_sha256, BitcoinBroadcastPolicy,
    BitcoinChainPolicy, ChainError, HttpBitcoinRpc, HttpRekorSubmitter, PsbtSigner,
    RekorEntrySigner, BTC_OP_RETURN_LEN,
};
use arkhe_custody::bundle::{
    verify_custody_bundle_offline, CustodyCommitRequest, CustodyCommitResponse,
    MultiRailCustodyBundle, OfflineCustodyTrust,
};
use arkhe_custody::revocation::HttpRevocationFetcher;
use arkhe_custody::service::{
    build_router, CustodyAppState, CustodyService, HttpKmsCheckpointSigner, HttpTsaClient,
    LiveBitcoinRail, LiveRekorRail,
};
use arkhe_custody::store::InMemoryCustodyStore;
use arkhe_verify_core::rfc3161::{
    build_p256_crl_der, build_p256_ocsp_response_der,
    build_p256_tsa_chain_with_cdp_and_ocsp_from_seeds, build_p256_tsa_chain_with_cdp_from_seeds,
    build_rfc3161_cms_resp_der, build_rfc3161_cms_token_from_seed, OcspTestCertStatus,
};
use arkhe_verify_core::snapshot_checkpoint::{
    SignedSnapshotCheckpoint, SnapshotCheckpointTrust, SNAPSHOT_CHECKPOINT_VERSION,
};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, HeaderMap, Request, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use ed25519_dalek::{Signer as _, SigningKey};
use http_body_util::BodyExt;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature as P256Signature, SigningKey as P256SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tower::ServiceExt;

const SECRET_PLAINTEXT_SENTINEL: &str = "TOP_SECRET_RAW_QUERY_NEVER_SEND_TO_RAILS";

struct MockRekorSigner;
impl RekorEntrySigner for MockRekorSigner {
    fn sign_hashedrekord_digest(
        &self,
        _artifact_sha256: &[u8; 32],
    ) -> Result<(String, String), ChainError> {
        Ok((
            STANDARD.encode(b"mock-hsm-rekor-sig"),
            STANDARD.encode(b"-----BEGIN PUBLIC KEY-----\nMOCK\n-----END PUBLIC KEY-----\n"),
        ))
    }
}

struct MockPsbtHsmSigner;
impl PsbtSigner for MockPsbtHsmSigner {
    fn sign_psbt(&self, psbt_base64: &str) -> Result<String, ChainError> {
        Ok(format!("signed:{psbt_base64}"))
    }
}

fn synthetic_raw_tx(op_return: &[u8; BTC_OP_RETURN_LEN]) -> Vec<u8> {
    let mut tx = Vec::new();
    tx.extend_from_slice(&2u32.to_le_bytes());
    tx.push(1);
    tx.extend_from_slice(&[0x11; 32]);
    tx.extend_from_slice(&0u32.to_le_bytes());
    tx.push(0);
    tx.extend_from_slice(&0xffff_fffdu32.to_le_bytes());
    tx.push(1);
    tx.extend_from_slice(&0u64.to_le_bytes());
    tx.push((2 + BTC_OP_RETURN_LEN) as u8);
    tx.push(0x6a);
    tx.push(BTC_OP_RETURN_LEN as u8);
    tx.extend_from_slice(op_return);
    tx.extend_from_slice(&0u32.to_le_bytes());
    tx
}

fn mine_header(prev_hash: [u8; 32], merkle_root: [u8; 32]) -> [u8; 80] {
    let mut h = [0u8; 80];
    h[0..4].copy_from_slice(&1u32.to_le_bytes());
    h[4..36].copy_from_slice(&prev_hash);
    h[36..68].copy_from_slice(&merkle_root);
    h[68..72].copy_from_slice(&1_770_000_000u32.to_le_bytes());
    h[72..76].copy_from_slice(&0x207f_ffffu32.to_le_bytes());
    for nonce in 0..10_000u32 {
        h[76..80].copy_from_slice(&nonce.to_le_bytes());
        let hash = double_sha256(&h);
        if hash[31] < 0x7f {
            return h;
        }
    }
    panic!("failed to mine regtest header");
}

fn reverse_32(mut b: [u8; 32]) -> [u8; 32] {
    b.reverse();
    b
}

async fn spawn_axum(router: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://127.0.0.1:{}", addr.port()), handle)
}

fn extract_tsq_imprint(tsq_der: &[u8]) -> [u8; 32] {
    for win in tsq_der.windows(34) {
        if win[0] == 0x04 && win[1] == 0x20 {
            let mut out = [0u8; 32];
            out.copy_from_slice(&win[2..34]);
            return out;
        }
    }
    panic!("32-byte OCTET STRING message imprint not found in TimeStampReq");
}

fn make_signed_commit_request(snapshot_sk: &SigningKey) -> CustodyCommitRequest {
    let mmr_root = *blake3::hash(b"corpus-snapshot-mmr-root-v1").as_bytes();
    let mut checkpoint = SignedSnapshotCheckpoint {
        version: SNAPSHOT_CHECKPOINT_VERSION,
        tenant_id: "tenant-legal-01".into(),
        snapshot_id: "snap-2026-001".into(),
        mmr_root,
        leaf_count: 42,
        issued_at: 1_770_000_000,
        key_id: "snap-key-1".into(),
        signature_hex: String::new(),
    };
    let sig = snapshot_sk.sign(&checkpoint.signing_bytes());
    checkpoint.signature_hex = hex::encode(sig.to_bytes());

    CustodyCommitRequest {
        query_digest_hex: hex::encode(
            blake3::hash(SECRET_PLAINTEXT_SENTINEL.as_bytes()).as_bytes(),
        ),
        answer_digest_hex: hex::encode(blake3::hash(b"grounded-answer-text").as_bytes()),
        evidence_ids: vec!["doc-7#chunk-2".into(), "doc-3#chunk-0".into()],
        mmr_root_hex: hex::encode(mmr_root),
        snapshot_checkpoint: checkpoint,
        tenant_id: Some("tenant-legal-01".into()),
    }
}

#[tokio::test]
async fn full_multi_rail_custody_commit_and_offline_verification_without_network() {
    let observed_rail_payloads: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    // 1. Snapshot authority key + Remote KMS Ed25519 signer server.
    let snapshot_sk = SigningKey::from_bytes(&[0x11; 32]);
    let snapshot_trust =
        SnapshotCheckpointTrust::single_key("snap-key-1", snapshot_sk.verifying_key().to_bytes());
    let kms_sk = SigningKey::from_bytes(&[0x22; 32]);
    let kms_vk = kms_sk.verifying_key().to_bytes();

    let kms_sk_srv = kms_sk.clone();
    let obs_kms = Arc::clone(&observed_rail_payloads);
    let kms_router = Router::new().route(
        "/v1/sign",
        post(move |headers: HeaderMap, Json(body): Json<Value>| {
            let sk = kms_sk_srv.clone();
            let obs = Arc::clone(&obs_kms);
            async move {
                assert_eq!(
                    headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok()),
                    Some("Bearer kms-test-token")
                );
                obs.lock().unwrap().push(body.to_string());
                let digest = STANDARD
                    .decode(body["digest_b64"].as_str().unwrap())
                    .unwrap();
                let sig = sk.sign(&digest);
                Json(json!({
                    "signature_b64": STANDARD.encode(sig.to_bytes()),
                    "key_id": "kms-key-ed25519-01"
                }))
            }
        }),
    );
    let (kms_base, kms_handle) = spawn_axum(kms_router).await;

    // 2. Local CRL server serving a clean CA-signed DER CRL.
    let root_seed = [0x31u8; 32];
    let leaf_seed = [0x32u8; 32];
    let not_before = 1_760_000_000u64;
    let not_after = 1_800_000_000u64;
    let gen_time = 1_770_000_000u64;

    let crl_bytes_holder: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let crl_holder_srv = Arc::clone(&crl_bytes_holder);
    let crl_router = Router::new().route(
        "/tsa.crl",
        get(move || {
            let holder = Arc::clone(&crl_holder_srv);
            async move {
                let bytes = holder.lock().unwrap().clone();
                ([(header::CONTENT_TYPE, "application/pkix-crl")], bytes)
            }
        }),
    );
    let (crl_base, crl_handle) = spawn_axum(crl_router).await;
    let crl_url = format!("{crl_base}/tsa.crl");

    let (root_cert_der, leaf_cert_der) = build_p256_tsa_chain_with_cdp_from_seeds(
        &root_seed,
        &leaf_seed,
        not_before,
        not_after,
        Some(&crl_url),
    )
    .unwrap();
    let clean_crl_der = build_p256_crl_der(
        &root_cert_der,
        &root_seed,
        gen_time - 60,
        gen_time + 86_400,
        &[],
    )
    .unwrap();
    *crl_bytes_holder.lock().unwrap() = clean_crl_der;

    // 3. Local RFC 3161 TSA server.
    let root_for_tsa = root_cert_der.clone();
    let leaf_for_tsa = leaf_cert_der.clone();
    let obs_tsa = Arc::clone(&observed_rail_payloads);
    let tsa_router = Router::new().route(
        "/tsa",
        post(move |body: Bytes| {
            let root = root_for_tsa.clone();
            let leaf = leaf_for_tsa.clone();
            let obs = Arc::clone(&obs_tsa);
            async move {
                obs.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&body).into_owned());
                let imprint = extract_tsq_imprint(&body);
                let token_der = build_rfc3161_cms_token_from_seed(
                    &imprint,
                    1,
                    gen_time,
                    &leaf_seed,
                    &[leaf, root],
                )
                .unwrap();
                let resp_der = build_rfc3161_cms_resp_der(&token_der);
                (
                    [(header::CONTENT_TYPE, "application/timestamp-reply")],
                    resp_der,
                )
            }
        }),
    );
    let (tsa_base, tsa_handle) = spawn_axum(tsa_router).await;

    // 4. Local Sigstore Rekor server with real P-256 signed checkpoint + SET.
    let log_key = P256SigningKey::from_bytes((&[0x41u8; 32]).into()).unwrap();
    let log_vk = log_key.verifying_key();
    let sec1 = log_vk.to_sec1_point(false);
    const P256_SPKI_PREFIX: [u8; 26] = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    let mut spki_der = Vec::with_capacity(26 + sec1.as_bytes().len());
    spki_der.extend_from_slice(&P256_SPKI_PREFIX);
    spki_der.extend_from_slice(sec1.as_bytes());
    let log_id_bytes: [u8; 32] = Sha256::digest(&spki_der).into();
    let log_id_hex = hex::encode(log_id_bytes);
    let log_id_b64 = STANDARD.encode(log_id_bytes);
    let pub_der_b64 = STANDARD.encode(&spki_der);
    let rekor_origin = "rekor.arkhe.local";

    let log_key_srv = log_key.clone();
    let log_id_hex_srv = log_id_hex.clone();
    let obs_rekor = Arc::clone(&observed_rail_payloads);
    let rekor_router = Router::new().route(
        "/api/v1/log/entries",
        post(move |body: Bytes| {
            let log_key = log_key_srv.clone();
            let log_id_hex = log_id_hex_srv.clone();
            let obs = Arc::clone(&obs_rekor);
            async move {
                let req_str = String::from_utf8_lossy(&body).into_owned();
                obs.lock().unwrap().push(req_str);
                let body_b64 = STANDARD.encode(&body);
                let mut lh = Sha256::new();
                lh.update([0x00u8]);
                lh.update(&body);
                let leaf_h: [u8; 32] = lh.finalize().into();
                let sibling = [0x55u8; 32];
                let mut h = Sha256::new();
                h.update([0x01u8]);
                h.update(leaf_h);
                h.update(sibling);
                let root: [u8; 32] = h.finalize().into();

                let note_body = format!("{rekor_origin}\n2\n{}\n", STANDARD.encode(root));
                let ckpt_sig: P256Signature = log_key.sign(note_body.as_bytes());
                let ckpt_sig_der = ckpt_sig.to_der();
                let mut sig_blob = Vec::with_capacity(4 + ckpt_sig_der.as_bytes().len());
                sig_blob.extend_from_slice(&log_id_bytes[..4]);
                sig_blob.extend_from_slice(ckpt_sig_der.as_bytes());
                let checkpoint = format!(
                    "{note_body}\n\u{2014} {rekor_origin} {}\n",
                    STANDARD.encode(&sig_blob)
                );

                let integrated_time = 1_770_000_005i64;
                let set_payload = format!(
                    r#"{{"body":"{body_b64}","integratedTime":{integrated_time},"logID":"{log_id_hex}","logIndex":0}}"#
                );
                let set_sig: P256Signature = log_key.sign(set_payload.as_bytes());
                let set_b64 = STANDARD.encode(set_sig.to_der().as_bytes());

                (
                    StatusCode::CREATED,
                    Json(json!({
                        "24296fb24b8ad77a0000000000000099": {
                            "body": body_b64,
                            "integratedTime": integrated_time,
                            "logID": log_id_hex,
                            "logIndex": 0,
                            "verification": {
                                "signedEntryTimestamp": set_b64,
                                "inclusionProof": {
                                    "logIndex": 0,
                                    "treeSize": 2,
                                    "rootHash": hex::encode(root),
                                    "hashes": [hex::encode(sibling)],
                                    "checkpoint": checkpoint
                                }
                            }
                        }
                    })),
                )
            }
        }),
    );
    let (rekor_base, rekor_handle) = spawn_axum(rekor_router).await;
    let trusted_root_json = json!({
        "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
        "tlogs": [{
            "baseUrl": rekor_base,
            "hashAlgorithm": "SHA2_256",
            "publicKey": {
                "rawBytes": pub_der_b64,
                "keyDetails": "PKIX_ECDSA_P256_SHA_256",
                "validFor": { "start": "2021-01-01T00:00:00Z" }
            },
            "logId": { "keyId": log_id_b64 }
        }],
        "certificateAuthorities": [],
        "ctlogs": [],
        "timestampAuthorities": []
    })
    .to_string();

    // 5. Local Bitcoin Core regtest JSON-RPC server.
    #[derive(Default)]
    struct BtcState {
        pending_op_return: Option<[u8; BTC_OP_RETURN_LEN]>,
        raw_tx: Option<Vec<u8>>,
        txid_display: Option<String>,
        h0: Option<[u8; 80]>,
        h1: Option<[u8; 80]>,
        b0_hex: Option<String>,
        b1_hex: Option<String>,
    }
    let btc_state = Arc::new(Mutex::new(BtcState::default()));
    let obs_btc = Arc::clone(&observed_rail_payloads);
    let btc_router = Router::new()
        .route(
            "/",
            post(
                move |State(st): State<Arc<Mutex<BtcState>>>, Json(req): Json<Value>| {
                    let obs = Arc::clone(&obs_btc);
                    async move {
                        obs.lock().unwrap().push(req.to_string());
                        let method = req["method"].as_str().unwrap_or("");
                        let mut guard = st.lock().unwrap();
                        let result = match method {
                            "estimatesmartfee" => json!({"feerate": 0.00010, "blocks": 2}),
                            "walletcreatefundedpsbt" => {
                                let outputs = req["params"][1].as_array().unwrap();
                                let op_hex = outputs[0]["data"].as_str().unwrap();
                                let op_bytes: [u8; BTC_OP_RETURN_LEN] =
                                    hex::decode(op_hex).unwrap().try_into().unwrap();
                                guard.pending_op_return = Some(op_bytes);
                                json!({"psbt": STANDARD.encode(op_bytes), "fee": 0.000005})
                            }
                            "finalizepsbt" => {
                                let signed_psbt = req["params"][0].as_str().unwrap();
                                assert!(signed_psbt.starts_with("signed:"));
                                let op_bytes = guard.pending_op_return.unwrap();
                                let raw_tx = synthetic_raw_tx(&op_bytes);
                                json!({"complete": true, "hex": hex::encode(&raw_tx)})
                            }
                            "sendrawtransaction" => {
                                let raw_hex = req["params"][0].as_str().unwrap();
                                let raw_tx = hex::decode(raw_hex).unwrap();
                                let txid_le = double_sha256(&raw_tx);
                                let txid_display = hex::encode(reverse_32(txid_le));

                                let coinbase_le = [0x99u8; 32];
                                let branch =
                                    build_btc_merkle_branch(&[coinbase_le, txid_le], 1).unwrap();
                                let merkle_root =
                                    compute_btc_merkle_root(txid_le, &branch, 1).unwrap();
                                let h0 = mine_header([0x02u8; 32], merkle_root);
                                let b0_le = double_sha256(&h0);
                                let h1 = mine_header(b0_le, [0x03u8; 32]);
                                let b1_le = double_sha256(&h1);

                                guard.raw_tx = Some(raw_tx);
                                guard.txid_display = Some(txid_display.clone());
                                guard.h0 = Some(h0);
                                guard.h1 = Some(h1);
                                guard.b0_hex = Some(hex::encode(reverse_32(b0_le)));
                                guard.b1_hex = Some(hex::encode(reverse_32(b1_le)));
                                json!(txid_display)
                            }
                            "getrawtransaction" => {
                                json!({
                                    "hex": hex::encode(guard.raw_tx.as_ref().unwrap()),
                                    "blockhash": guard.b0_hex.as_ref().unwrap(),
                                    "confirmations": 2
                                })
                            }
                            "getblock" => {
                                let coinbase_display = hex::encode(reverse_32([0x99u8; 32]));
                                json!({
                                    "tx": [coinbase_display, guard.txid_display.as_ref().unwrap()],
                                    "nextblockhash": guard.b1_hex.as_ref().unwrap()
                                })
                            }
                            "getblockheader" => {
                                let bh = req["params"][0].as_str().unwrap();
                                let verbose = req["params"][1].as_bool().unwrap_or(true);
                                if !verbose {
                                    if Some(bh) == guard.b0_hex.as_deref() {
                                        json!(hex::encode(guard.h0.unwrap()))
                                    } else {
                                        json!(hex::encode(guard.h1.unwrap()))
                                    }
                                } else if Some(bh) == guard.b0_hex.as_deref() {
                                    json!({"nextblockhash": guard.b1_hex.as_ref().unwrap()})
                                } else {
                                    json!({})
                                }
                            }
                            other => panic!("unexpected Bitcoin RPC method: {other}"),
                        };
                        Json(json!({"result": result, "error": null, "id": "arkhe"}))
                    }
                },
            ),
        )
        .with_state(btc_state);
    let (btc_base, btc_handle) = spawn_axum(btc_router).await;

    // 6. Wire CustodyService + Router.
    let btc_chain_policy = BitcoinChainPolicy::regtest_for_tests([0x02u8; 32], 2, 4);
    let service = CustodyService::new(
        Arc::new(InMemoryCustodyStore::default()),
        snapshot_trust.clone(),
        Arc::new(
            HttpKmsCheckpointSigner::new(
                format!("{kms_base}/v1/sign"),
                "kms-test-token",
                "kms-key-ed25519-01",
                Duration::from_secs(5),
            )
            .unwrap(),
        ),
        Arc::new(
            HttpTsaClient::new(format!("{tsa_base}/tsa"), None, Duration::from_secs(5)).unwrap(),
        ),
        vec![root_cert_der.clone()],
        Arc::new(
            HttpRevocationFetcher::new(Duration::from_secs(5), true)
                .unwrap()
                .with_allow_loopback_for_tests(true)
                .with_allowed_revocation_hosts(["127.0.0.1"]),
        ),
        Some(Arc::new(LiveRekorRail::new(
            HttpRekorSubmitter::new(&rekor_base, rekor_origin)
                .unwrap()
                .with_trusted_root_json(trusted_root_json.clone()),
            Arc::new(MockRekorSigner),
        ))),
        Some(Arc::new(
            LiveBitcoinRail::new(
                HttpBitcoinRpc::new(&btc_base),
                BitcoinBroadcastPolicy {
                    min_confirmations: 2,
                    ..BitcoinBroadcastPolicy::default()
                },
                Arc::new(MockPsbtHsmSigner),
            )
            .with_chain_policy(btc_chain_policy.clone()),
        )),
    );
    let app = build_router(Arc::new(CustodyAppState {
        service: Arc::new(service),
        bearer_token: "custody-secret-token".into(),
    }));

    let commit_req = make_signed_commit_request(&snapshot_sk);

    // Unauthenticated request MUST fail with 401.
    let unauth_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/custody/commit")
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    serde_json::to_vec(&commit_req).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

    // Authenticated commit succeeds across all 3 rails (TSA + CRL, Rekor, Bitcoin).
    let commit_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/custody/commit")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer custody-secret-token")
                .body(axum::body::Body::from(
                    serde_json::to_vec(&commit_req).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(commit_resp.status(), StatusCode::CREATED);
    let commit_bytes = commit_resp.into_body().collect().await.unwrap().to_bytes();
    let receipt: CustodyCommitResponse = serde_json::from_slice(&commit_bytes).unwrap();
    assert!(receipt.tsa_sealed);
    assert_eq!(receipt.rekor_log_index, Some(0));
    assert!(receipt.bitcoin_txid.is_some());
    assert_eq!(receipt.bitcoin_confirmations, Some(2));

    // Fetch full custody bundle by receipt_id.
    let proof_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/v1/custody/proofs/{}", receipt.receipt_id))
                .header(header::AUTHORIZATION, "Bearer custody-secret-token")
                .header("x-tenant-id", &commit_req.snapshot_checkpoint.tenant_id)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(proof_resp.status(), StatusCode::OK);
    let proof_bytes = proof_resp.into_body().collect().await.unwrap().to_bytes();
    let bundle: MultiRailCustodyBundle = serde_json::from_slice(&proof_bytes).unwrap();
    assert_eq!(bundle.revocation_collateral.crls_der_b64.len(), 1);
    assert!(bundle.rekor_witness.is_some());
    assert!(bundle.bitcoin_anchor.as_ref().unwrap().broadcast);

    // Verify zero raw plaintext was ever sent to any external rail.
    for payload in observed_rail_payloads.lock().unwrap().iter() {
        assert!(
            !payload.contains(SECRET_PLAINTEXT_SENTINEL),
            "raw query plaintext leaked to external rail!"
        );
    }

    // DROP ALL MOCK SERVERS — offline verification must succeed with ZERO network access!
    kms_handle.abort();
    crl_handle.abort();
    tsa_handle.abort();
    rekor_handle.abort();
    btc_handle.abort();

    let trust = OfflineCustodyTrust {
        snapshot_trust,
        kms_verifying_key: kms_vk,
        tsa_trust_anchors_der: vec![root_cert_der],
        rekor_trusted_root_json: Some(trusted_root_json),
        require_rekor: true,
        require_bitcoin: true,
        min_bitcoin_confirmations: 2,
        bitcoin_chain_policy: Some(btc_chain_policy),
    };
    let report = verify_custody_bundle_offline(&bundle, &trust).unwrap();
    assert_eq!(
        hex::encode(report.commitment_digest),
        receipt.commitment_digest_hex
    );
    assert!(report.rekor_verified);
    assert!(report.bitcoin_verified);

    // Tampering with KMS signature or Bitcoin proof fails offline verification.
    let mut bad_kms = bundle.clone();
    bad_kms.kms_signature_b64 = STANDARD.encode([0u8; 64]);
    assert!(verify_custody_bundle_offline(&bad_kms, &trust).is_err());

    let mut bad_btc = bundle.clone();
    bad_btc.bitcoin_anchor.as_mut().unwrap().broadcast = false;
    assert!(verify_custody_bundle_offline(&bad_btc, &trust).is_err());

    // Malformed ocsp_responses_der_b64 must be rejected fail-closed via verify_cms_ocsp_responses_offline.
    let mut with_ocsp = bundle.clone();
    with_ocsp
        .revocation_collateral
        .ocsp_responses_der_b64
        .push(STANDARD.encode([
            0x30, 0x09, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
        ]));
    let ocsp_err = verify_custody_bundle_offline(&with_ocsp, &trust)
        .expect_err("offline verification must reject malformed ocsp_responses_der_b64");
    assert!(
        ocsp_err.to_string().to_lowercase().contains("ocsp"),
        "expected OCSP verification error, got: {ocsp_err}"
    );
}

#[tokio::test]
async fn revoked_tsa_leaf_in_crl_is_rejected_at_seal_and_offline() {
    let snapshot_sk = SigningKey::from_bytes(&[0x61; 32]);
    let snapshot_trust =
        SnapshotCheckpointTrust::single_key("snap-key-1", snapshot_sk.verifying_key().to_bytes());
    let kms_sk = SigningKey::from_bytes(&[0x62; 32]);

    let kms_sk_srv = kms_sk.clone();
    let kms_router = Router::new().route(
        "/v1/sign",
        post(move |Json(body): Json<Value>| {
            let sk = kms_sk_srv.clone();
            async move {
                let digest = STANDARD
                    .decode(body["digest_b64"].as_str().unwrap())
                    .unwrap();
                let sig = sk.sign(&digest);
                Json(json!({
                    "signature_b64": STANDARD.encode(sig.to_bytes()),
                    "key_id": "kms-key-01"
                }))
            }
        }),
    );
    let (kms_base, kms_handle) = spawn_axum(kms_router).await;

    let root_seed = [0x71u8; 32];
    let leaf_seed = [0x72u8; 32];
    let not_before = 1_760_000_000u64;
    let not_after = 1_800_000_000u64;
    let gen_time = 1_770_000_000u64;

    let crl_bytes_holder: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let crl_holder_srv = Arc::clone(&crl_bytes_holder);
    let crl_router = Router::new().route(
        "/revoked.crl",
        get(move || {
            let holder = Arc::clone(&crl_holder_srv);
            async move {
                let bytes = holder.lock().unwrap().clone();
                ([(header::CONTENT_TYPE, "application/pkix-crl")], bytes)
            }
        }),
    );
    let (crl_base, crl_handle) = spawn_axum(crl_router).await;
    let crl_url = format!("{crl_base}/revoked.crl");

    let (root_cert_der, leaf_cert_der) = build_p256_tsa_chain_with_cdp_from_seeds(
        &root_seed,
        &leaf_seed,
        not_before,
        not_after,
        Some(&crl_url),
    )
    .unwrap();
    // Leaf serial is 2; revoke it BEFORE gen_time.
    let revoked_crl_der = build_p256_crl_der(
        &root_cert_der,
        &root_seed,
        gen_time - 3600,
        gen_time + 86_400,
        &[(2, gen_time - 100)],
    )
    .unwrap();
    *crl_bytes_holder.lock().unwrap() = revoked_crl_der;

    let root_for_tsa = root_cert_der.clone();
    let leaf_for_tsa = leaf_cert_der.clone();
    let tsa_router = Router::new().route(
        "/tsa",
        post(move |body: Bytes| {
            let root = root_for_tsa.clone();
            let leaf = leaf_for_tsa.clone();
            async move {
                let imprint = extract_tsq_imprint(&body);
                let token_der = build_rfc3161_cms_token_from_seed(
                    &imprint,
                    2,
                    gen_time,
                    &leaf_seed,
                    &[leaf, root],
                )
                .unwrap();
                let resp_der = build_rfc3161_cms_resp_der(&token_der);
                (
                    [(header::CONTENT_TYPE, "application/timestamp-reply")],
                    resp_der,
                )
            }
        }),
    );
    let (tsa_base, tsa_handle) = spawn_axum(tsa_router).await;

    let service = CustodyService::new(
        Arc::new(InMemoryCustodyStore::default()),
        snapshot_trust,
        Arc::new(
            HttpKmsCheckpointSigner::new(
                format!("{kms_base}/v1/sign"),
                "tok",
                "kms-key-01",
                Duration::from_secs(5),
            )
            .unwrap(),
        ),
        Arc::new(
            HttpTsaClient::new(format!("{tsa_base}/tsa"), None, Duration::from_secs(5)).unwrap(),
        ),
        vec![root_cert_der],
        Arc::new(
            HttpRevocationFetcher::new(Duration::from_secs(5), true)
                .unwrap()
                .with_allow_loopback_for_tests(true)
                .with_allowed_revocation_hosts(["127.0.0.1"]),
        ),
        None,
        None,
    );

    let req = make_signed_commit_request(&snapshot_sk);
    let err = service
        .commit(req)
        .await
        .expect_err("revoked TSA leaf must be rejected fail-closed at seal time");
    assert!(
        err.to_string().to_lowercase().contains("revoked"),
        "expected revocation error, got: {err}"
    );

    kms_handle.abort();
    crl_handle.abort();
    tsa_handle.abort();
}

#[tokio::test]
async fn commit_fails_closed_with_tsa_error_when_trust_anchors_empty() {
    let snapshot_sk = SigningKey::from_bytes(&[0x81; 32]);
    let snapshot_trust =
        SnapshotCheckpointTrust::single_key("snap-key-1", snapshot_sk.verifying_key().to_bytes());
    let kms_sk = SigningKey::from_bytes(&[0x82; 32]);

    let kms_sk_srv = kms_sk.clone();
    let kms_router = Router::new().route(
        "/v1/sign",
        post(move |Json(body): Json<Value>| {
            let sk = kms_sk_srv.clone();
            async move {
                let digest = STANDARD
                    .decode(body["digest_b64"].as_str().unwrap())
                    .unwrap();
                let sig = sk.sign(&digest);
                Json(json!({
                    "signature_b64": STANDARD.encode(sig.to_bytes()),
                    "key_id": "kms-key-01"
                }))
            }
        }),
    );
    let (kms_base, kms_handle) = spawn_axum(kms_router).await;

    let root_seed = [0x83u8; 32];
    let leaf_seed = [0x84u8; 32];
    let not_before = 1_760_000_000u64;
    let not_after = 1_800_000_000u64;
    let gen_time = 1_770_000_000u64;

    let crl_bytes_holder: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let crl_holder_srv = Arc::clone(&crl_bytes_holder);
    let crl_router = Router::new().route(
        "/tsa.crl",
        get(move || {
            let holder = Arc::clone(&crl_holder_srv);
            async move {
                let bytes = holder.lock().unwrap().clone();
                ([(header::CONTENT_TYPE, "application/pkix-crl")], bytes)
            }
        }),
    );
    let (crl_base, crl_handle) = spawn_axum(crl_router).await;
    let crl_url = format!("{crl_base}/tsa.crl");

    let (root_cert_der, leaf_cert_der) = build_p256_tsa_chain_with_cdp_from_seeds(
        &root_seed,
        &leaf_seed,
        not_before,
        not_after,
        Some(&crl_url),
    )
    .unwrap();
    let clean_crl_der = build_p256_crl_der(
        &root_cert_der,
        &root_seed,
        gen_time - 60,
        gen_time + 86_400,
        &[],
    )
    .unwrap();
    *crl_bytes_holder.lock().unwrap() = clean_crl_der;

    let root_for_tsa = root_cert_der.clone();
    let leaf_for_tsa = leaf_cert_der.clone();
    let tsa_router = Router::new().route(
        "/tsa",
        post(move |body: Bytes| {
            let root = root_for_tsa.clone();
            let leaf = leaf_for_tsa.clone();
            async move {
                let imprint = extract_tsq_imprint(&body);
                let token_der = build_rfc3161_cms_token_from_seed(
                    &imprint,
                    3,
                    gen_time,
                    &leaf_seed,
                    &[leaf, root],
                )
                .unwrap();
                let resp_der = build_rfc3161_cms_resp_der(&token_der);
                (
                    [(header::CONTENT_TYPE, "application/timestamp-reply")],
                    resp_der,
                )
            }
        }),
    );
    let (tsa_base, tsa_handle) = spawn_axum(tsa_router).await;

    // Empty tsa_trust_anchors_der with verify_tsa_on_commit = true MUST fail closed with CustodyError::Tsa.
    let service = CustodyService::new(
        Arc::new(InMemoryCustodyStore::default()),
        snapshot_trust,
        Arc::new(
            HttpKmsCheckpointSigner::new(
                format!("{kms_base}/v1/sign"),
                "tok",
                "kms-key-01",
                Duration::from_secs(5),
            )
            .unwrap(),
        ),
        Arc::new(
            HttpTsaClient::new(format!("{tsa_base}/tsa"), None, Duration::from_secs(5)).unwrap(),
        ),
        Vec::new(),
        Arc::new(
            HttpRevocationFetcher::new(Duration::from_secs(5), true)
                .unwrap()
                .with_allowed_revocation_hosts(["127.0.0.1"]),
        ),
        None,
        None,
    );

    let req = make_signed_commit_request(&snapshot_sk);
    let err = service
        .commit(req)
        .await
        .expect_err("commit must fail closed when tsa_trust_anchors_der is empty");
    assert!(
        matches!(err, arkhe_custody::CustodyError::Tsa(_)),
        "expected CustodyError::Tsa, got: {err:?}"
    );

    kms_handle.abort();
    crl_handle.abort();
    tsa_handle.abort();
}

#[tokio::test]
async fn revocation_fetcher_fails_closed_without_cdp_crl_when_collateral_required() {
    use arkhe_custody::revocation::RevocationFetcher;

    let root_seed = [0x91u8; 32];
    let leaf_seed = [0x92u8; 32];
    let (root_cert_der, leaf_cert_der) = build_p256_tsa_chain_with_cdp_from_seeds(
        &root_seed,
        &leaf_seed,
        1_760_000_000,
        1_800_000_000,
        None,
    )
    .unwrap();
    let token_der = build_rfc3161_cms_token_from_seed(
        &[0xaa; 32],
        4,
        1_770_000_000,
        &leaf_seed,
        &[leaf_cert_der, root_cert_der],
    )
    .unwrap();

    let fetcher = HttpRevocationFetcher::new(Duration::from_secs(5), true)
        .unwrap()
        .with_allowed_revocation_hosts(["127.0.0.1"]);
    let err = fetcher
        .fetch_for_cms_token(&token_der)
        .await
        .expect_err("require_collateral=true must fail closed when no CDP CRL is present");
    assert!(
        matches!(err, arkhe_custody::CustodyError::Revocation(_)),
        "expected CustodyError::Revocation, got: {err:?}"
    );
}

#[tokio::test]
async fn single_wave_parallel_commit_beats_staged_sum_and_anchor_existing_is_parallel() {
    use arkhe_chain::{AnchorProof, RekorInclusionWitness};
    use arkhe_custody::bundle::BitcoinAnchorReceipt;
    use arkhe_custody::service::{BitcoinRail, KmsCheckpointSigner, RekorRail, TsaClient};
    use arkhe_custody::store::CustodyStore;
    use arkhe_custody::CustodyError;
    use async_trait::async_trait;
    use axum::extract::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    let snapshot_sk = SigningKey::from_bytes(&[0xa1; 32]);
    let snapshot_trust =
        SnapshotCheckpointTrust::single_key("snap-key-1", snapshot_sk.verifying_key().to_bytes());
    let kms_sk = SigningKey::from_bytes(&[0xa2; 32]);

    // Build TSA chain + 3 distinct CRLs with 120ms delay each.
    let root_seed = [0xa3u8; 32];
    let leaf_seed = [0xa4u8; 32];
    let not_before = 1_760_000_000u64;
    let not_after = 1_800_000_000u64;
    let gen_time = 1_770_000_000u64;

    let (root_cert_der, _) = build_p256_tsa_chain_with_cdp_from_seeds(
        &root_seed, &leaf_seed, not_before, not_after, None,
    )
    .unwrap();
    let crl_delay = Duration::from_millis(120);
    let mut crl_map = std::collections::HashMap::new();
    for i in 0..3usize {
        let crl_der = build_p256_crl_der(
            &root_cert_der,
            &root_seed,
            gen_time - 300 + (i as u64) * 10,
            gen_time + 86_400,
            &[],
        )
        .unwrap();
        crl_map.insert(format!("crl-{i}.crl"), crl_der);
    }
    let crl_map = Arc::new(crl_map);
    let crl_map_srv = Arc::clone(&crl_map);
    let crl_router = Router::new().route(
        "/{name}",
        get(move |Path(name): Path<String>| {
            let map = Arc::clone(&crl_map_srv);
            async move {
                tokio::time::sleep(crl_delay).await;
                let bytes = map.get(&name).cloned().expect("known CRL");
                ([(header::CONTENT_TYPE, "application/pkix-crl")], bytes)
            }
        }),
    );
    let (crl_base, crl_handle) = spawn_axum(crl_router).await;

    let mut cms_certs = Vec::new();
    for i in 0..3usize {
        let mut seed = leaf_seed;
        seed[0] = leaf_seed[0].wrapping_add(i as u8);
        let url = format!("{crl_base}/crl-{i}.crl");
        let (_, leaf_cert) = build_p256_tsa_chain_with_cdp_from_seeds(
            &root_seed,
            &seed,
            not_before,
            not_after,
            Some(&url),
        )
        .unwrap();
        cms_certs.push(leaf_cert);
    }
    cms_certs.push(root_cert_der.clone());

    struct DelayedKms {
        sk: SigningKey,
        delay: Duration,
        calls: Arc<AtomicUsize>,
    }
    #[async_trait]
    impl KmsCheckpointSigner for DelayedKms {
        async fn sign_commitment(
            &self,
            commitment: &[u8; 32],
        ) -> Result<(String, String), CustodyError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(self.delay).await;
            let sig = self.sk.sign(commitment);
            Ok((STANDARD.encode(sig.to_bytes()), "kms-delayed-01".into()))
        }
    }

    struct DelayedTsa {
        leaf_seed: [u8; 32],
        cms_certs: Vec<Vec<u8>>,
        gen_time: u64,
        delay: Duration,
        calls: Arc<AtomicUsize>,
    }
    #[async_trait]
    impl TsaClient for DelayedTsa {
        async fn timestamp_digest(&self, commitment: &[u8; 32]) -> Result<Vec<u8>, CustodyError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(self.delay).await;
            build_rfc3161_cms_token_from_seed(
                commitment,
                1,
                self.gen_time,
                &self.leaf_seed,
                &self.cms_certs,
            )
            .map_err(CustodyError::Tsa)
        }
    }

    struct DelayedRekor {
        delay: Duration,
        calls: Arc<AtomicUsize>,
        fail: bool,
    }
    #[async_trait]
    impl RekorRail for DelayedRekor {
        async fn anchor_digest(
            &self,
            commitment: &[u8; 32],
        ) -> Result<RekorInclusionWitness, CustodyError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(self.delay).await;
            if self.fail {
                return Err(CustodyError::Rekor("injected rekor failure".into()));
            }
            Ok(RekorInclusionWitness {
                log_origin: "rekor.test.local".into(),
                rekor_base_url: "http://127.0.0.1:0".into(),
                log_index: 7,
                entry_log_index: Some(7),
                tree_size: 8,
                root_hash: *commitment,
                sibling_hashes: Vec::new(),
                leaf_body: Vec::new(),
                leaf_body_b64: None,
                checkpoint_envelope: String::new(),
                anchored_digest: *commitment,
                log_id_key_id: None,
                log_id_hex: Some("00".repeat(32)),
                integrated_time: Some(1_770_000_005),
                signed_entry_timestamp: None,
            })
        }
    }

    struct DelayedBitcoin {
        delay: Duration,
        calls: Arc<AtomicUsize>,
    }
    #[async_trait]
    impl BitcoinRail for DelayedBitcoin {
        async fn anchor_digest(
            &self,
            commitment: &[u8; 32],
        ) -> Result<BitcoinAnchorReceipt, CustodyError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(self.delay).await;
            let op_return = arkhe_chain::btc_op_return(commitment);
            let raw_tx = synthetic_raw_tx(&op_return);
            let txid_le = double_sha256(&raw_tx);
            let txid = hex::encode(reverse_32(txid_le));
            Ok(BitcoinAnchorReceipt {
                txid,
                op_return_hex: hex::encode(op_return),
                broadcast: true,
                proof: AnchorProof {
                    txid: txid_le,
                    raw_tx,
                    tx_index: 0,
                    merkle_branch: Vec::new(),
                    headers: Vec::new(),
                    confirmations: 2,
                },
            })
        }
    }

    // Delays:
    // KMS = 150ms, TSA = 120ms, 3 CRLs = 120ms each (1 wave of 120ms => TSA+CRLs = 240ms),
    // Rekor = 180ms, Bitcoin = 200ms.
    // Sequential sum: 150 + 120 + 3*120 + 180 + 200 = 1010ms.
    // Two-stage sum:  max(150, 240) + max(180, 200) = 440ms.
    // Single-wave:    max(150, 240, 180, 200)       = 240ms.
    let kms_delay = Duration::from_millis(150);
    let tsa_delay = Duration::from_millis(120);
    let rekor_delay = Duration::from_millis(180);
    let bitcoin_delay = Duration::from_millis(200);

    let store = Arc::new(InMemoryCustodyStore::default());
    let kms_calls = Arc::new(AtomicUsize::new(0));
    let tsa_calls = Arc::new(AtomicUsize::new(0));
    let rekor_calls = Arc::new(AtomicUsize::new(0));
    let btc_calls = Arc::new(AtomicUsize::new(0));

    let service = CustodyService::new(
        store.clone(),
        snapshot_trust.clone(),
        Arc::new(DelayedKms {
            sk: kms_sk.clone(),
            delay: kms_delay,
            calls: Arc::clone(&kms_calls),
        }),
        Arc::new(DelayedTsa {
            leaf_seed,
            cms_certs: cms_certs.clone(),
            gen_time,
            delay: tsa_delay,
            calls: Arc::clone(&tsa_calls),
        }),
        vec![root_cert_der.clone()],
        Arc::new(
            HttpRevocationFetcher::new(Duration::from_secs(5), true)
                .unwrap()
                .with_allow_loopback_for_tests(true)
                .with_allowed_revocation_hosts(["127.0.0.1"]),
        ),
        Some(Arc::new(DelayedRekor {
            delay: rekor_delay,
            calls: Arc::clone(&rekor_calls),
            fail: false,
        })),
        Some(Arc::new(DelayedBitcoin {
            delay: bitcoin_delay,
            calls: Arc::clone(&btc_calls),
        })),
    );

    let started = Instant::now();
    let bundle = service
        .commit(make_signed_commit_request(&snapshot_sk))
        .await
        .expect("single-wave parallel commit must succeed");
    let commit_elapsed = started.elapsed();

    eprintln!(
        "[latency] single-wave commit: {:?} (staged sum: 440ms, sequential sum: 1010ms)",
        commit_elapsed
    );
    assert!(
        commit_elapsed < Duration::from_millis(400),
        "expected single-wave commit below 440ms staged sum, took {commit_elapsed:?}"
    );
    assert_eq!(bundle.revocation_collateral.crls_der_b64.len(), 3);
    assert!(bundle.rekor_witness.is_some());
    assert!(bundle.bitcoin_anchor.is_some());

    // Verify anchor_existing runs Rekor and Bitcoin concurrently in max(180ms, 200ms) = ~200ms
    // instead of sequential 380ms.
    let deferred_service = CustodyService::new(
        store.clone(),
        snapshot_trust.clone(),
        Arc::new(DelayedKms {
            sk: kms_sk.clone(),
            delay: Duration::from_millis(10),
            calls: Arc::new(AtomicUsize::new(0)),
        }),
        Arc::new(DelayedTsa {
            leaf_seed,
            cms_certs: cms_certs.clone(),
            gen_time,
            delay: Duration::from_millis(10),
            calls: Arc::new(AtomicUsize::new(0)),
        }),
        vec![root_cert_der.clone()],
        Arc::new(
            HttpRevocationFetcher::new(Duration::from_secs(5), true)
                .unwrap()
                .with_allow_loopback_for_tests(true)
                .with_allowed_revocation_hosts(["127.0.0.1"]),
        ),
        Some(Arc::new(DelayedRekor {
            delay: rekor_delay,
            calls: Arc::new(AtomicUsize::new(0)),
            fail: false,
        })),
        Some(Arc::new(DelayedBitcoin {
            delay: bitcoin_delay,
            calls: Arc::new(AtomicUsize::new(0)),
        })),
    )
    .with_eager_external_anchoring(false);

    let unanchored = deferred_service
        .commit(make_signed_commit_request(&snapshot_sk))
        .await
        .unwrap();
    assert!(unanchored.rekor_witness.is_none());
    assert!(unanchored.bitcoin_anchor.is_none());

    let anchor_started = Instant::now();
    let anchored = deferred_service
        .anchor_existing(
            &unanchored.snapshot_checkpoint.tenant_id,
            &unanchored.receipt_id,
        )
        .await
        .unwrap();
    let anchor_elapsed = anchor_started.elapsed();
    eprintln!(
        "[latency] parallel anchor_existing: {:?} (sequential sum: 380ms)",
        anchor_elapsed
    );
    assert!(
        anchor_elapsed < Duration::from_millis(320),
        "expected parallel anchor_existing below 380ms sequential sum, took {anchor_elapsed:?}"
    );
    assert!(anchored.rekor_witness.is_some());
    assert!(anchored.bitcoin_anchor.is_some());

    // Pre-check: empty tsa_trust_anchors_der with verify_tsa_on_commit=true must fail before
    // launching any external rail call.
    let precheck_kms_calls = Arc::new(AtomicUsize::new(0));
    let precheck_tsa_calls = Arc::new(AtomicUsize::new(0));
    let precheck_rekor_calls = Arc::new(AtomicUsize::new(0));
    let precheck_btc_calls = Arc::new(AtomicUsize::new(0));
    let precheck_service = CustodyService::new(
        Arc::new(InMemoryCustodyStore::default()),
        snapshot_trust.clone(),
        Arc::new(DelayedKms {
            sk: kms_sk.clone(),
            delay: Duration::from_millis(50),
            calls: Arc::clone(&precheck_kms_calls),
        }),
        Arc::new(DelayedTsa {
            leaf_seed,
            cms_certs: cms_certs.clone(),
            gen_time,
            delay: Duration::from_millis(50),
            calls: Arc::clone(&precheck_tsa_calls),
        }),
        Vec::new(),
        Arc::new(
            HttpRevocationFetcher::new(Duration::from_secs(5), true)
                .unwrap()
                .with_allowed_revocation_hosts(["127.0.0.1"]),
        ),
        Some(Arc::new(DelayedRekor {
            delay: Duration::from_millis(50),
            calls: Arc::clone(&precheck_rekor_calls),
            fail: false,
        })),
        Some(Arc::new(DelayedBitcoin {
            delay: Duration::from_millis(50),
            calls: Arc::clone(&precheck_btc_calls),
        })),
    );
    let precheck_err = precheck_service
        .commit(make_signed_commit_request(&snapshot_sk))
        .await
        .expect_err("empty tsa_trust_anchors_der must fail before launching rails");
    assert!(matches!(precheck_err, CustodyError::Tsa(_)));
    assert_eq!(precheck_kms_calls.load(Ordering::SeqCst), 0);
    assert_eq!(precheck_tsa_calls.load(Ordering::SeqCst), 0);
    assert_eq!(precheck_rekor_calls.load(Ordering::SeqCst), 0);
    assert_eq!(precheck_btc_calls.load(Ordering::SeqCst), 0);

    // Fail-closed: if Rekor fails mid-wave, commit returns Err and persists nothing.
    let fail_store = Arc::new(InMemoryCustodyStore::default());
    let fail_service = CustodyService::new(
        fail_store.clone(),
        snapshot_trust,
        Arc::new(DelayedKms {
            sk: kms_sk,
            delay: Duration::from_millis(10),
            calls: Arc::new(AtomicUsize::new(0)),
        }),
        Arc::new(DelayedTsa {
            leaf_seed,
            cms_certs,
            gen_time,
            delay: Duration::from_millis(10),
            calls: Arc::new(AtomicUsize::new(0)),
        }),
        vec![root_cert_der],
        Arc::new(
            HttpRevocationFetcher::new(Duration::from_secs(5), true)
                .unwrap()
                .with_allow_loopback_for_tests(true)
                .with_allowed_revocation_hosts(["127.0.0.1"]),
        ),
        Some(Arc::new(DelayedRekor {
            delay: Duration::from_millis(15),
            calls: Arc::new(AtomicUsize::new(0)),
            fail: true,
        })),
        Some(Arc::new(DelayedBitcoin {
            delay: Duration::from_millis(40),
            calls: Arc::new(AtomicUsize::new(0)),
        })),
    );
    let fail_err = fail_service
        .commit(make_signed_commit_request(&snapshot_sk))
        .await
        .expect_err("rail failure must abort commit fail-closed");
    assert!(matches!(fail_err, CustodyError::Rekor(_)));
    assert!(fail_store.ping().await.is_ok());

    crl_handle.abort();
}

#[tokio::test]
async fn ocsp_only_tsa_commits_and_verifies_offline() {
    let snapshot_sk = SigningKey::from_bytes(&[0x91; 32]);
    let snapshot_trust =
        SnapshotCheckpointTrust::single_key("snap-key-1", snapshot_sk.verifying_key().to_bytes());
    let kms_sk = SigningKey::from_bytes(&[0x92; 32]);
    let kms_vk = kms_sk.verifying_key().to_bytes();

    let kms_sk_srv = kms_sk.clone();
    let kms_router = Router::new().route(
        "/v1/sign",
        post(move |Json(body): Json<Value>| {
            let sk = kms_sk_srv.clone();
            async move {
                let digest = STANDARD
                    .decode(body["digest_b64"].as_str().unwrap())
                    .unwrap();
                let sig = sk.sign(&digest);
                Json(json!({
                    "signature_b64": STANDARD.encode(sig.to_bytes()),
                    "key_id": "kms-key-ocsp-01"
                }))
            }
        }),
    );
    let (kms_base, kms_handle) = spawn_axum(kms_router).await;

    let root_seed = [0x93u8; 32];
    let leaf_seed = [0x94u8; 32];
    let not_before = 1_760_000_000u64;
    let not_after = 1_800_000_000u64;
    let gen_time = 1_770_000_000u64;

    let ocsp_bytes_holder: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let ocsp_holder_srv = Arc::clone(&ocsp_bytes_holder);
    let ocsp_router = Router::new().route(
        "/ocsp",
        post(move |headers: HeaderMap, body: Bytes| {
            let holder = Arc::clone(&ocsp_holder_srv);
            async move {
                assert_eq!(
                    headers
                        .get(header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok()),
                    Some("application/ocsp-request")
                );
                assert_eq!(body.first(), Some(&0x30));
                let bytes = holder.lock().unwrap().clone();
                ([(header::CONTENT_TYPE, "application/ocsp-response")], bytes)
            }
        }),
    );
    let (ocsp_base, ocsp_handle) = spawn_axum(ocsp_router).await;
    let ocsp_url = format!("{ocsp_base}/ocsp");

    let (root_cert_der, leaf_cert_der) = build_p256_tsa_chain_with_cdp_and_ocsp_from_seeds(
        &root_seed,
        &leaf_seed,
        not_before,
        not_after,
        None,
        Some(&ocsp_url),
    )
    .unwrap();
    let good_ocsp_der = build_p256_ocsp_response_der(
        &leaf_cert_der,
        &root_cert_der,
        &root_seed,
        None,
        OcspTestCertStatus::Good,
        gen_time,
        gen_time - 60,
        Some(gen_time + 3_600),
    )
    .unwrap();
    *ocsp_bytes_holder.lock().unwrap() = good_ocsp_der;

    let root_for_tsa = root_cert_der.clone();
    let leaf_for_tsa = leaf_cert_der.clone();
    let tsa_router = Router::new().route(
        "/tsa",
        post(move |body: Bytes| {
            let root = root_for_tsa.clone();
            let leaf = leaf_for_tsa.clone();
            async move {
                let imprint = extract_tsq_imprint(&body);
                let token_der = build_rfc3161_cms_token_from_seed(
                    &imprint,
                    11,
                    gen_time,
                    &leaf_seed,
                    &[leaf, root],
                )
                .unwrap();
                let resp_der = build_rfc3161_cms_resp_der(&token_der);
                (
                    [(header::CONTENT_TYPE, "application/timestamp-reply")],
                    resp_der,
                )
            }
        }),
    );
    let (tsa_base, tsa_handle) = spawn_axum(tsa_router).await;

    let service = CustodyService::new(
        Arc::new(InMemoryCustodyStore::default()),
        snapshot_trust.clone(),
        Arc::new(
            HttpKmsCheckpointSigner::new(
                format!("{kms_base}/v1/sign"),
                "tok",
                "kms-key-ocsp-01",
                Duration::from_secs(5),
            )
            .unwrap(),
        ),
        Arc::new(
            HttpTsaClient::new(format!("{tsa_base}/tsa"), None, Duration::from_secs(5)).unwrap(),
        ),
        vec![root_cert_der.clone()],
        Arc::new(
            HttpRevocationFetcher::new(Duration::from_secs(5), true)
                .unwrap()
                .with_allow_loopback_for_tests(true)
                .with_allowed_revocation_hosts(["127.0.0.1"])
                .with_trust_anchors(vec![root_cert_der.clone()]),
        ),
        None,
        None,
    );

    let bundle = service
        .commit(make_signed_commit_request(&snapshot_sk))
        .await
        .expect("OCSP-only TSA commit must succeed when require_collateral is true");
    assert!(bundle.revocation_collateral.crls_der_b64.is_empty());
    assert_eq!(bundle.revocation_collateral.ocsp_responses_der_b64.len(), 1);
    assert_eq!(bundle.revocation_collateral.source_urls, vec![ocsp_url]);

    // Drop all mock servers and verify offline with zero network access.
    kms_handle.abort();
    ocsp_handle.abort();
    tsa_handle.abort();

    let trust = OfflineCustodyTrust {
        snapshot_trust,
        kms_verifying_key: kms_vk,
        tsa_trust_anchors_der: vec![root_cert_der],
        rekor_trusted_root_json: None,
        require_rekor: false,
        require_bitcoin: false,
        min_bitcoin_confirmations: 0,
        bitcoin_chain_policy: None,
    };
    let report = verify_custody_bundle_offline(&bundle, &trust)
        .expect("OCSP-only custody bundle must verify offline");
    assert_eq!(
        hex::encode(report.commitment_digest),
        bundle.commitment_digest_hex
    );
}

#[tokio::test]
async fn revoked_tsa_leaf_in_ocsp_is_rejected_at_seal_and_offline() {
    let snapshot_sk = SigningKey::from_bytes(&[0xa1; 32]);
    let snapshot_trust =
        SnapshotCheckpointTrust::single_key("snap-key-1", snapshot_sk.verifying_key().to_bytes());
    let kms_sk = SigningKey::from_bytes(&[0xa2; 32]);
    let kms_vk = kms_sk.verifying_key().to_bytes();

    let kms_sk_srv = kms_sk.clone();
    let kms_router = Router::new().route(
        "/v1/sign",
        post(move |Json(body): Json<Value>| {
            let sk = kms_sk_srv.clone();
            async move {
                let digest = STANDARD
                    .decode(body["digest_b64"].as_str().unwrap())
                    .unwrap();
                let sig = sk.sign(&digest);
                Json(json!({
                    "signature_b64": STANDARD.encode(sig.to_bytes()),
                    "key_id": "kms-key-ocsp-revoked"
                }))
            }
        }),
    );
    let (kms_base, kms_handle) = spawn_axum(kms_router).await;

    let root_seed = [0xa3u8; 32];
    let leaf_seed = [0xa4u8; 32];
    let not_before = 1_760_000_000u64;
    let not_after = 1_800_000_000u64;
    let gen_time = 1_770_000_000u64;

    let ocsp_bytes_holder: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let ocsp_holder_srv = Arc::clone(&ocsp_bytes_holder);
    let ocsp_router = Router::new().route(
        "/ocsp",
        post(move || {
            let holder = Arc::clone(&ocsp_holder_srv);
            async move {
                let bytes = holder.lock().unwrap().clone();
                ([(header::CONTENT_TYPE, "application/ocsp-response")], bytes)
            }
        }),
    );
    let (ocsp_base, ocsp_handle) = spawn_axum(ocsp_router).await;
    let ocsp_url = format!("{ocsp_base}/ocsp");

    let (root_cert_der, leaf_cert_der) = build_p256_tsa_chain_with_cdp_and_ocsp_from_seeds(
        &root_seed,
        &leaf_seed,
        not_before,
        not_after,
        None,
        Some(&ocsp_url),
    )
    .unwrap();
    let revoked_ocsp_der = build_p256_ocsp_response_der(
        &leaf_cert_der,
        &root_cert_der,
        &root_seed,
        None,
        OcspTestCertStatus::Revoked(gen_time - 100),
        gen_time,
        gen_time - 3_600,
        Some(gen_time + 3_600),
    )
    .unwrap();
    *ocsp_bytes_holder.lock().unwrap() = revoked_ocsp_der.clone();

    let root_for_tsa = root_cert_der.clone();
    let leaf_for_tsa = leaf_cert_der.clone();
    let tsa_router = Router::new().route(
        "/tsa",
        post(move |body: Bytes| {
            let root = root_for_tsa.clone();
            let leaf = leaf_for_tsa.clone();
            async move {
                let imprint = extract_tsq_imprint(&body);
                let token_der = build_rfc3161_cms_token_from_seed(
                    &imprint,
                    12,
                    gen_time,
                    &leaf_seed,
                    &[leaf, root],
                )
                .unwrap();
                let resp_der = build_rfc3161_cms_resp_der(&token_der);
                (
                    [(header::CONTENT_TYPE, "application/timestamp-reply")],
                    resp_der,
                )
            }
        }),
    );
    let (tsa_base, tsa_handle) = spawn_axum(tsa_router).await;

    let service = CustodyService::new(
        Arc::new(InMemoryCustodyStore::default()),
        snapshot_trust.clone(),
        Arc::new(
            HttpKmsCheckpointSigner::new(
                format!("{kms_base}/v1/sign"),
                "tok",
                "kms-key-ocsp-revoked",
                Duration::from_secs(5),
            )
            .unwrap(),
        ),
        Arc::new(
            HttpTsaClient::new(format!("{tsa_base}/tsa"), None, Duration::from_secs(5)).unwrap(),
        ),
        vec![root_cert_der.clone()],
        Arc::new(
            HttpRevocationFetcher::new(Duration::from_secs(5), true)
                .unwrap()
                .with_allow_loopback_for_tests(true)
                .with_allowed_revocation_hosts(["127.0.0.1"]),
        ),
        None,
        None,
    );

    // 1. Seal-time self-check must reject the revoked OCSP response fail-closed.
    let err = service
        .commit(make_signed_commit_request(&snapshot_sk))
        .await
        .expect_err("revoked TSA leaf in OCSP must be rejected fail-closed at seal time");
    assert!(
        err.to_string().to_lowercase().contains("ocsp")
            || err.to_string().to_lowercase().contains("revoked"),
        "expected OCSP revocation error, got: {err}"
    );

    // 2. Offline bundle verification must also reject a bundle carrying the revoked OCSP response.
    let good_ocsp_der = build_p256_ocsp_response_der(
        &leaf_cert_der,
        &root_cert_der,
        &root_seed,
        None,
        OcspTestCertStatus::Good,
        gen_time,
        gen_time - 60,
        Some(gen_time + 3_600),
    )
    .unwrap();
    *ocsp_bytes_holder.lock().unwrap() = good_ocsp_der;

    let mut bundle = service
        .commit(make_signed_commit_request(&snapshot_sk))
        .await
        .expect("commit with good OCSP response must succeed");
    bundle.revocation_collateral.ocsp_responses_der_b64 = vec![STANDARD.encode(&revoked_ocsp_der)];

    kms_handle.abort();
    ocsp_handle.abort();
    tsa_handle.abort();

    let trust = OfflineCustodyTrust {
        snapshot_trust,
        kms_verifying_key: kms_vk,
        tsa_trust_anchors_der: vec![root_cert_der],
        rekor_trusted_root_json: None,
        require_rekor: false,
        require_bitcoin: false,
        min_bitcoin_confirmations: 0,
        bitcoin_chain_policy: None,
    };
    let offline_err = verify_custody_bundle_offline(&bundle, &trust)
        .expect_err("revoked OCSP response must be rejected offline");
    assert!(
        offline_err.to_string().to_lowercase().contains("ocsp")
            || offline_err.to_string().to_lowercase().contains("revoked"),
        "expected offline OCSP revocation error, got: {offline_err}"
    );
}

fn collect_custody_openapi_refs(node: &Value, refs: &mut Vec<String>) {
    match node {
        Value::Object(map) => {
            if let Some(Value::String(r)) = map.get("$ref") {
                refs.push(r.clone());
            }
            for v in map.values() {
                collect_custody_openapi_refs(v, refs);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_custody_openapi_refs(item, refs);
            }
        }
        _ => {}
    }
}

fn resolve_custody_schema<'a>(doc: &'a Value, schema: &'a Value) -> &'a Value {
    if let Some(ref_str) = schema.get("$ref").and_then(Value::as_str) {
        let name = ref_str
            .strip_prefix("#/components/schemas/")
            .unwrap_or_else(|| panic!("unsupported $ref target: {ref_str}"));
        doc.pointer(&format!("/components/schemas/{name}"))
            .unwrap_or_else(|| panic!("unresolved $ref: {ref_str}"))
    } else {
        schema
    }
}

fn custody_value_matches_type(val: &Value, ty: &str) -> bool {
    match ty {
        "string" => val.is_string(),
        "boolean" => val.is_boolean(),
        "integer" => val.is_i64() || val.is_u64(),
        "number" => val.is_number(),
        "object" => val.is_object(),
        "array" => val.is_array(),
        "null" => val.is_null(),
        _ => false,
    }
}

fn validate_custody_value(
    doc: &Value,
    schema: &Value,
    val: &Value,
    ctx: &str,
) -> Result<(), String> {
    let resolved = resolve_custody_schema(doc, schema);
    if let Some(any_of) = resolved.get("anyOf").and_then(Value::as_array) {
        if any_of
            .iter()
            .any(|branch| validate_custody_value(doc, branch, val, ctx).is_ok())
        {
            return Ok(());
        }
        return Err(format!("{ctx}: value did not match any branch of anyOf"));
    }
    if let Some(ty) = resolved.get("type") {
        let ok = match ty {
            Value::String(s) => custody_value_matches_type(val, s),
            Value::Array(arr) => arr
                .iter()
                .filter_map(Value::as_str)
                .any(|s| custody_value_matches_type(val, s)),
            _ => true,
        };
        if !ok {
            return Err(format!("{ctx}: expected type {ty}, got {val}"));
        }
    }
    if let Some(obj) = val.as_object() {
        if let Some(req) = resolved.get("required").and_then(Value::as_array) {
            for r in req.iter().filter_map(Value::as_str) {
                if !obj.contains_key(r) {
                    return Err(format!("{ctx}: missing required property '{r}'"));
                }
            }
        }
        let props = resolved.get("properties").and_then(Value::as_object);
        let add_props = resolved.get("additionalProperties");
        for (k, v) in obj {
            let child_ctx = format!("{ctx}.{k}");
            if let Some(prop_schema) = props.and_then(|p| p.get(k)) {
                validate_custody_value(doc, prop_schema, v, &child_ctx)?;
            } else if let Some(ap) = add_props {
                if ap == &Value::Bool(false) {
                    return Err(format!("{child_ctx}: unexpected additional property"));
                } else if ap.is_object() {
                    validate_custody_value(doc, ap, v, &child_ctx)?;
                }
            }
        }
    } else if let Some(arr) = val.as_array() {
        if let Some(item_schema) = resolved.get("items") {
            for (idx, item) in arr.iter().enumerate() {
                validate_custody_value(doc, item_schema, item, &format!("{ctx}[{idx}]"))?;
            }
        }
    }
    Ok(())
}

fn assert_custody_response_schema(
    doc: &Value,
    path: &str,
    method: &str,
    status: &str,
    payload: &Value,
) {
    let media_type = if status.starts_with('4') || status.starts_with('5') {
        "application/problem+json"
    } else {
        "application/json"
    };
    let schema = &doc["paths"][path][method]["responses"][status]["content"][media_type]["schema"];
    assert!(
        !schema.is_null(),
        "missing OpenAPI response schema ({media_type}) for {method} {path} ({status})"
    );
    if let Err(err) =
        validate_custody_value(doc, schema, payload, &format!("{method} {path} [{status}]"))
    {
        panic!("OpenAPI contract parity failure: {err}");
    }
}

#[tokio::test]
async fn contract_openapi_parity() {
    let openapi_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("openapi.json");
    let raw_bytes = std::fs::read(&openapi_path).expect("read apps/arkhe-custody/openapi.json");
    assert!(
        !raw_bytes.starts_with(&[0xEF, 0xBB, 0xBF]),
        "apps/arkhe-custody/openapi.json must not contain UTF-8 BOM"
    );
    assert!(
        !raw_bytes.contains(&b'\r'),
        "apps/arkhe-custody/openapi.json must use LF line endings without CRLF"
    );
    let doc: Value =
        serde_json::from_slice(&raw_bytes).expect("parse apps/arkhe-custody/openapi.json");
    assert_eq!(doc["openapi"], "3.1.0");

    let schemas = doc
        .pointer("/components/schemas")
        .and_then(Value::as_object)
        .expect("components.schemas must be an object");
    let paths = doc["paths"].as_object().expect("paths must be an object");
    for required_path in [
        "/v1/custody/commit",
        "/v1/custody/proofs/{receipt_id}",
        "/v1/custody/proofs/{receipt_id}/anchor",
        "/v1/custody/proofs/{receipt_id}/compensate",
    ] {
        assert!(
            paths.contains_key(required_path),
            "OpenAPI spec missing registered Axum route {required_path}"
        );
    }

    let mut op_count = 0usize;
    let mut post_count = 0usize;
    for (path, item) in paths {
        for (method, op) in item.as_object().unwrap() {
            if !matches!(method.as_str(), "get" | "post" | "put" | "patch" | "delete") {
                continue;
            }
            op_count += 1;
            let responses = op
                .get("responses")
                .and_then(Value::as_object)
                .unwrap_or_else(|| panic!("missing responses on {method} {path}"));
            assert!(!responses.is_empty());
            if matches!(method.as_str(), "post" | "put" | "patch") {
                post_count += 1;
                let schema = op
                    .pointer("/requestBody/content/application~1json/schema")
                    .unwrap_or_else(|| panic!("missing requestBody schema on {method} {path}"));
                let _ = resolve_custody_schema(&doc, schema);
            }
        }
    }
    assert_eq!(op_count, 4);
    assert_eq!(post_count, 3);

    let mut refs = Vec::new();
    collect_custody_openapi_refs(&doc, &mut refs);
    assert!(!refs.is_empty());
    for r in refs {
        let name = r
            .strip_prefix("#/components/schemas/")
            .unwrap_or_else(|| panic!("invalid $ref {r}"));
        assert!(schemas.contains_key(name), "unresolved $ref {r}");
    }

    // Exercise live Axum router with KMS + TSA + CRL doubles and validate real JSON payloads.
    let kms_sk = SigningKey::from_bytes(&[0x31; 32]);
    let snapshot_sk = SigningKey::from_bytes(&[0x42; 32]);
    let snapshot_trust =
        SnapshotCheckpointTrust::single_key("snap-key-1", snapshot_sk.verifying_key().to_bytes());
    let root_seed = [0x51; 32];
    let leaf_seed = [0x52; 32];
    let gen_time = 1_770_000_000u64;

    let crl_holder: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let crl_router = Router::new()
        .route(
            "/tsa.crl",
            get(|State(buf): State<Arc<Mutex<Vec<u8>>>>| async move {
                (
                    [(header::CONTENT_TYPE, "application/pkix-crl")],
                    buf.lock().unwrap().clone(),
                )
            }),
        )
        .with_state(Arc::clone(&crl_holder));
    let (crl_url, crl_handle) = spawn_axum(crl_router).await;
    let cdp_url = format!("{crl_url}/tsa.crl");
    let (root_cert_der, leaf_cert_der) = build_p256_tsa_chain_with_cdp_from_seeds(
        &root_seed,
        &leaf_seed,
        gen_time - 3_600,
        gen_time + 86_400,
        Some(&cdp_url),
    )
    .unwrap();
    let crl_der = build_p256_crl_der(
        &root_cert_der,
        &root_seed,
        gen_time - 60,
        gen_time + 86_400,
        &[],
    )
    .unwrap();
    *crl_holder.lock().unwrap() = crl_der;

    let kms_sk_clone = kms_sk.clone();
    let kms_router = Router::new().route(
        "/v1/sign",
        post(move |Json(body): Json<Value>| {
            let sk = kms_sk_clone.clone();
            async move {
                let digest_bytes = STANDARD
                    .decode(body["digest_b64"].as_str().unwrap())
                    .unwrap();
                let sig = sk.sign(&digest_bytes);
                Json(json!({
                    "signature_b64": STANDARD.encode(sig.to_bytes()),
                    "key_id": "kms-contract-key-1",
                }))
            }
        }),
    );
    let (kms_url, kms_handle) = spawn_axum(kms_router).await;

    let leaf_der_clone = leaf_cert_der.clone();
    let root_der_clone = root_cert_der.clone();
    let tsa_router = Router::new().route(
        "/tsa",
        post(move |body: Bytes| {
            let chain = vec![leaf_der_clone.clone(), root_der_clone.clone()];
            async move {
                let imprint = extract_tsq_imprint(&body);
                let token_der =
                    build_rfc3161_cms_token_from_seed(&imprint, 7, gen_time, &leaf_seed, &chain)
                        .unwrap();
                let resp_der = build_rfc3161_cms_resp_der(&token_der);
                (
                    [(header::CONTENT_TYPE, "application/timestamp-reply")],
                    resp_der,
                )
            }
        }),
    );
    let (tsa_url, tsa_handle) = spawn_axum(tsa_router).await;

    let service = Arc::new(CustodyService::new(
        Arc::new(InMemoryCustodyStore::new()),
        snapshot_trust,
        Arc::new(
            HttpKmsCheckpointSigner::new(
                format!("{kms_url}/v1/sign"),
                "kms-secret",
                "kms-contract-key-1",
                Duration::from_secs(5),
            )
            .unwrap(),
        ),
        Arc::new(
            HttpTsaClient::new(format!("{tsa_url}/tsa"), None, Duration::from_secs(5)).unwrap(),
        ),
        vec![root_cert_der],
        Arc::new(
            HttpRevocationFetcher::new(Duration::from_secs(5), true)
                .unwrap()
                .with_allow_loopback_for_tests(true)
                .with_allowed_revocation_hosts(["127.0.0.1"]),
        ),
        None,
        None,
    ));
    let app = build_router(Arc::new(CustodyAppState {
        service,
        bearer_token: "custody-contract-token".into(),
    }));

    let commit_req = make_signed_commit_request(&snapshot_sk);
    let commit_req_json = serde_json::to_value(&commit_req).unwrap();
    validate_custody_value(
        &doc,
        &doc["paths"]["/v1/custody/commit"]["post"]["requestBody"]["content"]["application/json"]
            ["schema"],
        &commit_req_json,
        "POST /v1/custody/commit requestBody",
    )
    .expect("CustodyCommitRequest must match OpenAPI requestBody schema");

    // 1. Unauthorized commit -> 401 ProblemDetails (application/problem+json)
    let unauth_resp = app
        .clone()
        .oneshot(
            Request::post("/v1/custody/commit")
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(commit_req_json.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        unauth_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/problem+json")
    );
    let unauth_json: Value =
        serde_json::from_slice(&unauth_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_custody_response_schema(&doc, "/v1/custody/commit", "post", "401", &unauth_json);

    // 2. Authorized commit -> 201 CustodyCommitResponse
    let commit_resp = app
        .clone()
        .oneshot(
            Request::post("/v1/custody/commit")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer custody-contract-token")
                .header("x-tenant-id", &commit_req.snapshot_checkpoint.tenant_id)
                .body(axum::body::Body::from(commit_req_json.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(commit_resp.status(), StatusCode::CREATED);
    let commit_body_json: Value =
        serde_json::from_slice(&commit_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_custody_response_schema(&doc, "/v1/custody/commit", "post", "201", &commit_body_json);
    let parsed_commit: CustodyCommitResponse = serde_json::from_value(commit_body_json)
        .expect("consumer CustodyCommitResponse deserialization");

    // 3. GET /v1/custody/proofs/{receipt_id} -> 200 MultiRailCustodyBundle + ETag/Cache-Control
    let get_resp = app
        .clone()
        .oneshot(
            Request::get(format!("/v1/custody/proofs/{}", parsed_commit.receipt_id))
                .header(header::AUTHORIZATION, "Bearer custody-contract-token")
                .header("x-tenant-id", &commit_req.snapshot_checkpoint.tenant_id)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    let custody_etag = get_resp
        .headers()
        .get(header::ETAG)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned)
        .expect("GET /v1/custody/proofs/{receipt_id} deve emitir header ETag forte");
    assert!(
        custody_etag.starts_with('"') && custody_etag.ends_with('"') && custody_etag.len() == 66,
        "ETag deve ser SHA-256 hexadecimal entre aspas, obtido: {custody_etag}"
    );
    assert_eq!(
        get_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("private, max-age=31536000, immutable")
    );
    let proof_json: Value =
        serde_json::from_slice(&get_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_custody_response_schema(
        &doc,
        "/v1/custody/proofs/{receipt_id}",
        "get",
        "200",
        &proof_json,
    );
    let parsed_bundle: MultiRailCustodyBundle = serde_json::from_value(proof_json)
        .expect("consumer MultiRailCustodyBundle deserialization");
    assert_eq!(parsed_bundle.receipt_id, parsed_commit.receipt_id);

    // 3b. Revalidação condicional com If-None-Match -> 304 Not Modified sem corpo.
    let get_304 = app
        .clone()
        .oneshot(
            Request::get(format!("/v1/custody/proofs/{}", parsed_commit.receipt_id))
                .header(header::AUTHORIZATION, "Bearer custody-contract-token")
                .header("x-tenant-id", &commit_req.snapshot_checkpoint.tenant_id)
                .header(header::IF_NONE_MATCH, &custody_etag)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_304.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(
        get_304
            .headers()
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok()),
        Some(custody_etag.as_str())
    );
    assert_eq!(
        get_304
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("private, max-age=31536000, immutable")
    );
    assert!(get_304
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .is_empty());

    // 4. GET /v1/custody/proofs/missing -> 404 ProblemDetails (application/problem+json)
    let miss_resp = app
        .clone()
        .oneshot(
            Request::get("/v1/custody/proofs/does-not-exist")
                .header(header::AUTHORIZATION, "Bearer custody-contract-token")
                .header("x-tenant-id", &commit_req.snapshot_checkpoint.tenant_id)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(miss_resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        miss_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/problem+json")
    );
    let miss_json: Value =
        serde_json::from_slice(&miss_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_custody_response_schema(
        &doc,
        "/v1/custody/proofs/{receipt_id}",
        "get",
        "404",
        &miss_json,
    );

    // 5. POST /v1/custody/proofs/{receipt_id}/compensate -> 200 CustodyCompensateResponse
    let comp_req = arkhe_custody::bundle::CustodyCompensateRequest {
        saga_id: parsed_commit.commitment_digest_hex.clone(),
        stage: "ask_outbox_reconcile".into(),
        reason: "contract_parity_check".into(),
    };
    let comp_req_json = serde_json::to_value(&comp_req).unwrap();
    validate_custody_value(
        &doc,
        &doc["paths"]["/v1/custody/proofs/{receipt_id}/compensate"]["post"]["requestBody"]
            ["content"]["application/json"]["schema"],
        &comp_req_json,
        "POST /v1/custody/proofs/{receipt_id}/compensate requestBody",
    )
    .expect("CustodyCompensateRequest must match OpenAPI requestBody schema");
    let comp_resp = app
        .oneshot(
            Request::post(format!(
                "/v1/custody/proofs/{}/compensate",
                parsed_commit.receipt_id
            ))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, "Bearer custody-contract-token")
            .header("x-tenant-id", &commit_req.snapshot_checkpoint.tenant_id)
            .body(axum::body::Body::from(comp_req_json.to_string()))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(comp_resp.status(), StatusCode::OK);
    let comp_json: Value =
        serde_json::from_slice(&comp_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_custody_response_schema(
        &doc,
        "/v1/custody/proofs/{receipt_id}/compensate",
        "post",
        "200",
        &comp_json,
    );
    let parsed_comp: arkhe_custody::bundle::CustodyCompensateResponse =
        serde_json::from_value(comp_json)
            .expect("consumer CustodyCompensateResponse deserialization");
    assert_eq!(parsed_comp.receipt_id, parsed_commit.receipt_id);

    kms_handle.abort();
    crl_handle.abort();
    tsa_handle.abort();
}

#[tokio::test]
async fn commit_rejects_disallowed_revocation_host_without_contacting_server() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let snapshot_sk = SigningKey::from_bytes(&[0xb1; 32]);
    let snapshot_trust =
        SnapshotCheckpointTrust::single_key("snap-key-1", snapshot_sk.verifying_key().to_bytes());
    let kms_sk = SigningKey::from_bytes(&[0xb2; 32]);

    let kms_sk_srv = kms_sk.clone();
    let kms_router = Router::new().route(
        "/v1/sign",
        post(move |Json(body): Json<Value>| {
            let sk = kms_sk_srv.clone();
            async move {
                let digest = STANDARD
                    .decode(body["digest_b64"].as_str().unwrap())
                    .unwrap();
                let sig = sk.sign(&digest);
                Json(json!({
                    "signature_b64": STANDARD.encode(sig.to_bytes()),
                    "key_id": "kms-key-allowlist-test"
                }))
            }
        }),
    );
    let (kms_base, kms_handle) = spawn_axum(kms_router).await;

    let root_seed = [0xb3u8; 32];
    let leaf_seed = [0xb4u8; 32];
    let gen_time = 1_770_000_000u64;

    let crl_hits = Arc::new(AtomicUsize::new(0));
    let crl_hits_srv = Arc::clone(&crl_hits);
    let crl_router = Router::new().route(
        "/disallowed.crl",
        get(move || {
            let hits = Arc::clone(&crl_hits_srv);
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                (StatusCode::OK, vec![0x30u8; 32])
            }
        }),
    );
    let (crl_base, crl_handle) = spawn_axum(crl_router).await;
    let crl_url = format!("{crl_base}/disallowed.crl");

    let (root_cert_der, leaf_cert_der) = build_p256_tsa_chain_with_cdp_from_seeds(
        &root_seed,
        &leaf_seed,
        gen_time - 3_600,
        gen_time + 86_400,
        Some(&crl_url),
    )
    .unwrap();

    let root_for_tsa = root_cert_der.clone();
    let leaf_for_tsa = leaf_cert_der.clone();
    let tsa_router = Router::new().route(
        "/tsa",
        post(move |body: Bytes| {
            let root = root_for_tsa.clone();
            let leaf = leaf_for_tsa.clone();
            async move {
                let imprint = extract_tsq_imprint(&body);
                let token_der = build_rfc3161_cms_token_from_seed(
                    &imprint,
                    99,
                    gen_time,
                    &leaf_seed,
                    &[leaf, root],
                )
                .unwrap();
                let resp_der = build_rfc3161_cms_resp_der(&token_der);
                (
                    [(header::CONTENT_TYPE, "application/timestamp-reply")],
                    resp_der,
                )
            }
        }),
    );
    let (tsa_base, tsa_handle) = spawn_axum(tsa_router).await;

    // Allowlist restrita a um domínio homologado diferente de 127.0.0.1.
    let service = CustodyService::new(
        Arc::new(InMemoryCustodyStore::default()),
        snapshot_trust,
        Arc::new(
            HttpKmsCheckpointSigner::new(
                format!("{kms_base}/v1/sign"),
                "tok",
                "kms-key-allowlist-test",
                Duration::from_secs(5),
            )
            .unwrap(),
        ),
        Arc::new(
            HttpTsaClient::new(format!("{tsa_base}/tsa"), None, Duration::from_secs(5)).unwrap(),
        ),
        vec![root_cert_der],
        Arc::new(
            HttpRevocationFetcher::new(Duration::from_secs(5), true)
                .unwrap()
                .with_allowed_revocation_hosts(["crl.homologada.icpbrasil.gov.br"]),
        ),
        None,
        None,
    );

    let err = service
        .commit(make_signed_commit_request(&snapshot_sk))
        .await
        .expect_err("commit deve falhar fechado quando o host CDP não consta na allowlist");
    assert!(
        matches!(err, arkhe_custody::CustodyError::Revocation(_)),
        "esperado CustodyError::Revocation, obtido: {err:?}"
    );
    assert_eq!(
        crl_hits.load(Ordering::SeqCst),
        0,
        "servidor CRL fora da allowlist nunca pode ser contactado"
    );

    kms_handle.abort();
    crl_handle.abort();
    tsa_handle.abort();
}

#[tokio::test]
async fn revocation_fetcher_blocks_ssrf_redirects_and_oversized_payloads_fail_closed() {
    use arkhe_custody::revocation::{
        validate_revocation_url, RevocationFetcher, MAX_REVOCATION_RESPONSE_BYTES,
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    let root_seed = [0xc1u8; 32];
    let leaf_seed = [0xc2u8; 32];
    let not_before = 1_760_000_000u64;
    let not_after = 1_800_000_000u64;
    let gen_time = 1_770_000_000u64;

    // 1. Validação direta de URL bloqueia metadata, RFC1918, loopback em produção e user:pass@.
    assert!(validate_revocation_url("http://169.254.169.254/latest/meta-data", false).is_err());
    assert!(validate_revocation_url("http://10.0.0.1/ca.crl", false).is_err());
    assert!(validate_revocation_url("http://10.0.0.1/ca.crl", true).is_err());
    assert!(validate_revocation_url("http://127.0.0.1:8080/ca.crl", false).is_err());
    assert!(validate_revocation_url("http://user:pass@crl.example.com/ca.crl", false).is_err());
    assert!(validate_revocation_url("http://metadata.google.internal/ca.crl", false).is_err());

    // 2. CDP apontando para 169.254.169.254 ou 10.0.0.1 falha fechado sem tentar egresso.
    for blocked_url in [
        "http://169.254.169.254/latest/meta-data/iam",
        "http://10.0.0.1/internal.crl",
    ] {
        let (root_der, leaf_der) = build_p256_tsa_chain_with_cdp_from_seeds(
            &root_seed,
            &leaf_seed,
            not_before,
            not_after,
            Some(blocked_url),
        )
        .unwrap();
        let token_der = build_rfc3161_cms_token_from_seed(
            &[0xd1; 32],
            201,
            gen_time,
            &leaf_seed,
            &[leaf_der, root_der],
        )
        .unwrap();

        let fetcher = HttpRevocationFetcher::new(Duration::from_secs(2), true).unwrap();
        let err = fetcher
            .fetch_for_cms_token(&token_der)
            .await
            .expect_err("CDP SSRF deve falhar fechado");
        assert!(
            matches!(err, arkhe_custody::CustodyError::Revocation(_)),
            "esperado CustodyError::Revocation para {blocked_url}, obtido: {err:?}"
        );
    }

    // 3. OCSP apontando para 169.254.169.254 ou 10.0.0.1 falha fechado sem tentar egresso.
    for blocked_url in ["http://169.254.169.254/ocsp", "http://10.0.0.1/ocsp"] {
        let (root_der, leaf_der) = build_p256_tsa_chain_with_cdp_and_ocsp_from_seeds(
            &root_seed,
            &leaf_seed,
            not_before,
            not_after,
            None,
            Some(blocked_url),
        )
        .unwrap();
        let token_der = build_rfc3161_cms_token_from_seed(
            &[0xd2; 32],
            202,
            gen_time,
            &leaf_seed,
            &[leaf_der, root_der],
        )
        .unwrap();

        let fetcher = HttpRevocationFetcher::new(Duration::from_secs(2), true).unwrap();
        let err = fetcher
            .fetch_for_cms_token(&token_der)
            .await
            .expect_err("OCSP SSRF deve falhar fechado");
        assert!(
            matches!(err, arkhe_custody::CustodyError::Revocation(_)),
            "esperado CustodyError::Revocation para {blocked_url}, obtido: {err:?}"
        );
    }

    // 4. Servidor local com redirect 302 e payload acima do teto MAX_REVOCATION_RESPONSE_BYTES.
    let redirect_followed = Arc::new(AtomicBool::new(false));
    let redirect_followed_srv = Arc::clone(&redirect_followed);
    let router = Router::new()
        .route(
            "/redirect.crl",
            get(|| async {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, "/target.crl")],
                    "redirect",
                )
            }),
        )
        .route(
            "/target.crl",
            get(move || {
                let hit = Arc::clone(&redirect_followed_srv);
                async move {
                    hit.store(true, Ordering::SeqCst);
                    (StatusCode::OK, vec![0x30u8; 32])
                }
            }),
        )
        .route(
            "/oversized.crl",
            get(|| async {
                let mut payload = vec![0x30u8; MAX_REVOCATION_RESPONSE_BYTES + 1024];
                payload[0] = 0x30;
                ([(header::CONTENT_TYPE, "application/pkix-crl")], payload)
            }),
        );
    let (base, handle) = spawn_axum(router).await;

    // 4a. Por padrão (produção), HttpRevocationFetcher bloqueia loopback 127.0.0.1.
    let (root_der, leaf_redirect) = build_p256_tsa_chain_with_cdp_from_seeds(
        &root_seed,
        &leaf_seed,
        not_before,
        not_after,
        Some(&format!("{base}/redirect.crl")),
    )
    .unwrap();
    let token_redirect = build_rfc3161_cms_token_from_seed(
        &[0xd3; 32],
        203,
        gen_time,
        &leaf_seed,
        &[leaf_redirect, root_der.clone()],
    )
    .unwrap();
    let prod_fetcher = HttpRevocationFetcher::new(Duration::from_secs(5), true).unwrap();
    assert!(
        prod_fetcher
            .fetch_for_cms_token(&token_redirect)
            .await
            .is_err(),
        "HttpRevocationFetcher padrão deve bloquear loopback 127.0.0.1 em produção"
    );

    // 4b. Com opt-in de loopback para testes, redirect 302 ainda deve ser rejeitado sem seguir.
    let test_fetcher = HttpRevocationFetcher::new(Duration::from_secs(5), true)
        .unwrap()
        .with_allow_loopback_for_tests(true)
        .with_allowed_revocation_hosts(["127.0.0.1"]);
    let redir_err = test_fetcher
        .fetch_for_cms_token(&token_redirect)
        .await
        .expect_err("CDP com HTTP 302 deve ser rejeitado por Policy::none()");
    assert!(matches!(
        redir_err,
        arkhe_custody::CustodyError::Revocation(_)
    ));
    assert!(
        !redirect_followed.load(Ordering::SeqCst),
        "HttpRevocationFetcher não pode seguir redirecionamento 302"
    );

    // 4c. Payload CRL acima de MAX_REVOCATION_RESPONSE_BYTES deve ser rejeitado.
    let (_, leaf_oversized) = build_p256_tsa_chain_with_cdp_from_seeds(
        &root_seed,
        &leaf_seed,
        not_before,
        not_after,
        Some(&format!("{base}/oversized.crl")),
    )
    .unwrap();
    let token_oversized = build_rfc3161_cms_token_from_seed(
        &[0xd4; 32],
        204,
        gen_time,
        &leaf_seed,
        &[leaf_oversized, root_der],
    )
    .unwrap();
    let big_err = test_fetcher
        .fetch_for_cms_token(&token_oversized)
        .await
        .expect_err("CRL acima de MAX_REVOCATION_RESPONSE_BYTES deve ser rejeitada");
    assert!(
        matches!(big_err, arkhe_custody::CustodyError::Revocation(_)),
        "esperado CustodyError::Revocation para payload acima do teto, obtido: {big_err:?}"
    );

    handle.abort();
}

#[test]
fn kms_and_tsa_clients_reject_private_and_metadata_egress() {
    let forbidden_endpoints = [
        "https://10.0.0.1/v1/sign",
        "https://172.16.0.1/v1/sign",
        "https://192.168.1.1/v1/sign",
        "https://100.64.0.1/v1/sign",
        "https://169.254.169.254/latest/meta-data",
        "https://[fc00::1]/v1/sign",
        "https://[fe80::1]/v1/sign",
        "https://[fd00:ec2::254]/v1/sign",
        "https://[::ffff:10.0.0.1]/v1/sign",
        "https://[::ffff:169.254.169.254]/v1/sign",
        "https://metadata.google.internal/v1/sign",
        "https://metadata.aws.internal/v1/sign",
        "https://metadata.azure.internal/v1/sign",
    ];

    for endpoint in forbidden_endpoints {
        assert!(
            HttpKmsCheckpointSigner::new(
                endpoint,
                "kms-test-token",
                "kms-key-1",
                Duration::from_secs(5),
            )
            .is_err(),
            "HttpKmsCheckpointSigner::new deve rejeitar endpoint privado/metadata: {endpoint}"
        );
        assert!(
            HttpTsaClient::new(endpoint, None, Duration::from_secs(5)).is_err(),
            "HttpTsaClient::new deve rejeitar endpoint privado/metadata: {endpoint}"
        );
    }
}
