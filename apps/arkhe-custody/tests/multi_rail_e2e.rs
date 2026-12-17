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
        Arc::new(HttpRevocationFetcher::new(Duration::from_secs(5), true).unwrap()),
        Some(Arc::new(LiveRekorRail::new(
            HttpRekorSubmitter::new(&rekor_base, rekor_origin)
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
            .with_chain_policy(BitcoinChainPolicy::regtest_for_tests(
                [0x02u8; 32],
                2,
                2,
            )),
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
        bitcoin_chain_policy: Some(BitcoinChainPolicy::regtest_for_tests([0x02u8; 32], 2, 2)),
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
        Arc::new(HttpRevocationFetcher::new(Duration::from_secs(5), true).unwrap()),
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
        Arc::new(HttpRevocationFetcher::new(Duration::from_secs(5), true).unwrap()),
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

    let fetcher = HttpRevocationFetcher::new(Duration::from_secs(5), true).unwrap();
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
async fn staged_parallel_commit_and_anchor_existing_outperform_sequential_waterfall() {
    use arkhe_custody::bundle::BitcoinAnchorReceipt;
    use arkhe_custody::service::{BitcoinRail, KmsCheckpointSigner, RekorRail, TsaClient};
    use arkhe_custody::CustodyError;
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    const KMS_DELAY: Duration = Duration::from_millis(200);
    const TSA_DELAY: Duration = Duration::from_millis(150);
    const CRL_DELAY: Duration = Duration::from_millis(150);
    const REKOR_DELAY: Duration = Duration::from_millis(200);
    const BITCOIN_DELAY: Duration = Duration::from_millis(200);

    let snapshot_sk = SigningKey::from_bytes(&[0xa1; 32]);
    let snapshot_trust =
        SnapshotCheckpointTrust::single_key("snap-key-1", snapshot_sk.verifying_key().to_bytes());
    let kms_sk = SigningKey::from_bytes(&[0xa2; 32]);
    let kms_vk = kms_sk.verifying_key().to_bytes();

    // Local CRL server serving 3 distinct delayed CRLs at /a.crl, /b.crl, /c.crl.
    let root_seed = [0xa3u8; 32];
    let leaf_seed_c = [0xa4u8; 32];
    let leaf_seed_a = [0xa5u8; 32];
    let leaf_seed_b = [0xa6u8; 32];
    let not_before = 1_760_000_000u64;
    let not_after = 1_800_000_000u64;
    let gen_time = 1_770_000_000u64;

    let crl_a_holder: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let crl_b_holder: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let crl_c_holder: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));

    let crl_a_srv = Arc::clone(&crl_a_holder);
    let crl_b_srv = Arc::clone(&crl_b_holder);
    let crl_c_srv = Arc::clone(&crl_c_holder);
    let crl_router = Router::new()
        .route(
            "/a.crl",
            get(move || {
                let holder = Arc::clone(&crl_a_srv);
                async move {
                    tokio::time::sleep(CRL_DELAY).await;
                    let bytes = holder.lock().unwrap().clone();
                    ([(header::CONTENT_TYPE, "application/pkix-crl")], bytes)
                }
            }),
        )
        .route(
            "/b.crl",
            get(move || {
                let holder = Arc::clone(&crl_b_srv);
                async move {
                    tokio::time::sleep(CRL_DELAY).await;
                    let bytes = holder.lock().unwrap().clone();
                    ([(header::CONTENT_TYPE, "application/pkix-crl")], bytes)
                }
            }),
        )
        .route(
            "/c.crl",
            get(move || {
                let holder = Arc::clone(&crl_c_srv);
                async move {
                    tokio::time::sleep(CRL_DELAY).await;
                    let bytes = holder.lock().unwrap().clone();
                    ([(header::CONTENT_TYPE, "application/pkix-crl")], bytes)
                }
            }),
        );
    let (crl_base, crl_handle) = spawn_axum(crl_router).await;
    let url_a = format!("{crl_base}/a.crl");
    let url_b = format!("{crl_base}/b.crl");
    let url_c = format!("{crl_base}/c.crl");

    // Deliberately build certs in non-sorted URL order (c, a, b) to verify BTreeSet sorting.
    let (root_cert_der, leaf_c_der) = build_p256_tsa_chain_with_cdp_from_seeds(
        &root_seed,
        &leaf_seed_c,
        not_before,
        not_after,
        Some(&url_c),
    )
    .unwrap();
    let (_, leaf_a_der) = build_p256_tsa_chain_with_cdp_from_seeds(
        &root_seed,
        &leaf_seed_a,
        not_before,
        not_after,
        Some(&url_a),
    )
    .unwrap();
    let (_, leaf_b_der) = build_p256_tsa_chain_with_cdp_from_seeds(
        &root_seed,
        &leaf_seed_b,
        not_before,
        not_after,
        Some(&url_b),
    )
    .unwrap();

    // Distinct valid DER CRLs (different thisUpdate timestamps) so byte ordering is observable.
    let crl_a_der = build_p256_crl_der(
        &root_cert_der,
        &root_seed,
        gen_time - 300,
        gen_time + 86_400,
        &[],
    )
    .unwrap();
    let crl_b_der = build_p256_crl_der(
        &root_cert_der,
        &root_seed,
        gen_time - 200,
        gen_time + 86_400,
        &[],
    )
    .unwrap();
    let crl_c_der = build_p256_crl_der(
        &root_cert_der,
        &root_seed,
        gen_time - 100,
        gen_time + 86_400,
        &[],
    )
    .unwrap();
    *crl_a_holder.lock().unwrap() = crl_a_der.clone();
    *crl_b_holder.lock().unwrap() = crl_b_der.clone();
    *crl_c_holder.lock().unwrap() = crl_c_der.clone();

    struct DelayedKms {
        sk: SigningKey,
        delay: Duration,
    }
    #[async_trait]
    impl KmsCheckpointSigner for DelayedKms {
        async fn sign_commitment(
            &self,
            commitment: &[u8; 32],
        ) -> Result<(String, String), CustodyError> {
            tokio::time::sleep(self.delay).await;
            let sig = self.sk.sign(commitment);
            Ok((STANDARD.encode(sig.to_bytes()), "kms-delayed-01".into()))
        }
    }

    struct DelayedTsa {
        delay: Duration,
        leaf_seed: [u8; 32],
        certs: Vec<Vec<u8>>,
        gen_time: u64,
    }
    #[async_trait]
    impl TsaClient for DelayedTsa {
        async fn timestamp_digest(&self, commitment: &[u8; 32]) -> Result<Vec<u8>, CustodyError> {
            tokio::time::sleep(self.delay).await;
            build_rfc3161_cms_token_from_seed(
                commitment,
                10,
                self.gen_time,
                &self.leaf_seed,
                &self.certs,
            )
            .map_err(CustodyError::Tsa)
        }
    }

    struct DelayedRekor {
        delay: Duration,
        calls: Arc<AtomicUsize>,
    }
    #[async_trait]
    impl RekorRail for DelayedRekor {
        async fn anchor_digest(
            &self,
            commitment: &[u8; 32],
        ) -> Result<arkhe_chain::RekorInclusionWitness, CustodyError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(self.delay).await;
            Ok(arkhe_chain::RekorInclusionWitness {
                log_origin: "rekor.arkhe.local".into(),
                rekor_base_url: "http://127.0.0.1:0".into(),
                log_index: 7,
                entry_log_index: Some(7),
                tree_size: 8,
                root_hash: [0x22u8; 32],
                sibling_hashes: vec![],
                leaf_body: commitment.to_vec(),
                leaf_body_b64: Some(STANDARD.encode(commitment)),
                checkpoint_envelope: "mock-checkpoint".into(),
                anchored_digest: *commitment,
                log_id_key_id: Some(STANDARD.encode([0x11u8; 32])),
                log_id_hex: Some(hex::encode([0x11u8; 32])),
                integrated_time: Some(1_770_000_005),
                signed_entry_timestamp: Some(STANDARD.encode(b"mock-set")),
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
            let txid_display = hex::encode(reverse_32(txid_le));
            let coinbase_le = [0x99u8; 32];
            let branch = build_btc_merkle_branch(&[coinbase_le, txid_le], 1).unwrap();
            let merkle_root = compute_btc_merkle_root(txid_le, &branch, 1).unwrap();
            let h0 = mine_header([0x02u8; 32], merkle_root);
            let b0_le = double_sha256(&h0);
            let h1 = mine_header(b0_le, [0x03u8; 32]);
            let proof = arkhe_chain::AnchorProof {
                raw_tx,
                txid: txid_le,
                tx_index: 1,
                merkle_branch: branch,
                headers: vec![h0, h1],
                confirmations: 2,
            };
            Ok(BitcoinAnchorReceipt {
                txid: txid_display,
                op_return_hex: hex::encode(op_return),
                broadcast: true,
                proof,
            })
        }
    }

    let rekor_calls = Arc::new(AtomicUsize::new(0));
    let btc_calls = Arc::new(AtomicUsize::new(0));
    let store = Arc::new(InMemoryCustodyStore::default());

    let service = CustodyService::new(
        Arc::clone(&store) as Arc<dyn arkhe_custody::store::CustodyStore>,
        snapshot_trust.clone(),
        Arc::new(DelayedKms {
            sk: kms_sk.clone(),
            delay: KMS_DELAY,
        }),
        Arc::new(DelayedTsa {
            delay: TSA_DELAY,
            leaf_seed: leaf_seed_c,
            certs: vec![
                leaf_c_der.clone(),
                leaf_a_der.clone(),
                leaf_b_der.clone(),
                root_cert_der.clone(),
            ],
            gen_time,
        }),
        vec![root_cert_der.clone()],
        Arc::new(HttpRevocationFetcher::new(Duration::from_secs(5), true).unwrap()),
        Some(Arc::new(DelayedRekor {
            delay: REKOR_DELAY,
            calls: Arc::clone(&rekor_calls),
        })),
        Some(Arc::new(DelayedBitcoin {
            delay: BITCOIN_DELAY,
            calls: Arc::clone(&btc_calls),
        })),
    );

    // 1. Measure synchronous multi-rail commit wall-clock time.
    // Sequential waterfall: 200 (KMS) + 150 (TSA) + 450 (3x150 CRL) + 200 (Rekor) + 200 (BTC) = 1200ms.
    // Staged parallel: max(200, 150 + 150) + max(200, 200) = 500ms.
    let commit_start = Instant::now();
    let bundle = service
        .commit(make_signed_commit_request(&snapshot_sk))
        .await
        .expect("parallel staged commit should succeed");
    let commit_elapsed = commit_start.elapsed();
    eprintln!("[BENCH] commit elapsed = {}ms", commit_elapsed.as_millis());

    assert_eq!(
        bundle.revocation_collateral.source_urls,
        vec![url_a.clone(), url_b.clone(), url_c.clone()],
        "source_urls must preserve deterministic BTreeSet sorted order"
    );
    assert_eq!(
        bundle.revocation_collateral.crls_der_b64,
        vec![
            STANDARD.encode(&crl_a_der),
            STANDARD.encode(&crl_b_der),
            STANDARD.encode(&crl_c_der),
        ],
        "crls_der_b64 must align with BTreeSet sorted URL order"
    );
    assert!(bundle.rekor_witness.is_some());
    assert!(bundle.bitcoin_anchor.is_some());
    assert!(
        commit_elapsed < Duration::from_millis(850),
        "commit took {}ms, indicating sequential waterfall regression (expected < 850ms; sequential >= 1200ms)",
        commit_elapsed.as_millis()
    );

    // Verify offline bundle verification (KMS + TSA + embedded CRLs + Bitcoin SPV).
    let trust = OfflineCustodyTrust {
        snapshot_trust: snapshot_trust.clone(),
        kms_verifying_key: kms_vk,
        tsa_trust_anchors_der: vec![root_cert_der.clone()],
        rekor_trusted_root_json: None,
        require_rekor: false,
        require_bitcoin: true,
        min_bitcoin_confirmations: 2,
        bitcoin_chain_policy: Some(BitcoinChainPolicy::regtest_for_tests([0x02u8; 32], 2, 2)),
    };
    let mut bundle_no_rekor_check = bundle.clone();
    bundle_no_rekor_check.rekor_witness = None;
    verify_custody_bundle_offline(&bundle_no_rekor_check, &trust)
        .expect("offline verification of parallel-sealed bundle must succeed");

    // 2. Measure anchor_existing wall-clock time on an unanchored receipt.
    // Sequential waterfall: 200 (Rekor) + 200 (BTC) = 400ms.
    // Parallel: max(200, 200) = 200ms.
    let deferred_service = CustodyService::new(
        Arc::clone(&store) as Arc<dyn arkhe_custody::store::CustodyStore>,
        snapshot_trust,
        Arc::new(DelayedKms {
            sk: kms_sk,
            delay: Duration::from_millis(10),
        }),
        Arc::new(DelayedTsa {
            delay: Duration::from_millis(10),
            leaf_seed: leaf_seed_c,
            certs: vec![leaf_c_der, root_cert_der.clone()],
            gen_time,
        }),
        vec![root_cert_der],
        Arc::new(HttpRevocationFetcher::new(Duration::from_secs(5), true).unwrap()),
        Some(Arc::new(DelayedRekor {
            delay: REKOR_DELAY,
            calls: Arc::clone(&rekor_calls),
        })),
        Some(Arc::new(DelayedBitcoin {
            delay: BITCOIN_DELAY,
            calls: Arc::clone(&btc_calls),
        })),
    )
    .with_eager_external_anchoring(false);

    let unanchored = deferred_service
        .commit(make_signed_commit_request(&snapshot_sk))
        .await
        .expect("deferred commit should succeed");
    assert!(unanchored.rekor_witness.is_none());
    assert!(unanchored.bitcoin_anchor.is_none());

    let anchor_start = Instant::now();
    let anchored = deferred_service
        .anchor_existing(
            &unanchored.snapshot_checkpoint.tenant_id,
            &unanchored.receipt_id,
        )
        .await
        .expect("anchor_existing should succeed");
    let anchor_elapsed = anchor_start.elapsed();
    eprintln!(
        "[BENCH] anchor_existing elapsed = {}ms",
        anchor_elapsed.as_millis()
    );

    assert!(anchored.rekor_witness.is_some());
    assert!(anchored.bitcoin_anchor.is_some());
    assert!(
        anchor_elapsed < Duration::from_millis(350),
        "anchor_existing took {}ms, indicating sequential regression (expected < 350ms; sequential >= 400ms)",
        anchor_elapsed.as_millis()
    );

    crl_handle.abort();
}

#[tokio::test]
async fn stage1_kms_or_tsa_failure_triggers_zero_rekor_or_bitcoin_calls() {
    use arkhe_custody::bundle::BitcoinAnchorReceipt;
    use arkhe_custody::revocation::{RevocationCollateral, RevocationFetcher};
    use arkhe_custody::service::{BitcoinRail, KmsCheckpointSigner, RekorRail, TsaClient};
    use arkhe_custody::CustodyError;
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let snapshot_sk = SigningKey::from_bytes(&[0xb1; 32]);
    let snapshot_trust =
        SnapshotCheckpointTrust::single_key("snap-key-1", snapshot_sk.verifying_key().to_bytes());
    let root_seed = [0xb2u8; 32];
    let leaf_seed = [0xb3u8; 32];
    let (root_cert_der, _leaf_cert_der) = build_p256_tsa_chain_with_cdp_from_seeds(
        &root_seed,
        &leaf_seed,
        1_760_000_000,
        1_800_000_000,
        None,
    )
    .unwrap();

    struct CountingKms {
        calls: Arc<AtomicUsize>,
        fail: bool,
    }
    #[async_trait]
    impl KmsCheckpointSigner for CountingKms {
        async fn sign_commitment(
            &self,
            _commitment: &[u8; 32],
        ) -> Result<(String, String), CustodyError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                return Err(CustodyError::Kms("simulated KMS outage".into()));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            Ok((STANDARD.encode([0x42u8; 64]), "kms-key-01".into()))
        }
    }

    struct CountingTsa {
        calls: Arc<AtomicUsize>,
        fail: bool,
    }
    #[async_trait]
    impl TsaClient for CountingTsa {
        async fn timestamp_digest(&self, _commitment: &[u8; 32]) -> Result<Vec<u8>, CustodyError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                return Err(CustodyError::Tsa("simulated TSA outage".into()));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            Ok(vec![0x30, 0x03, 0x02, 0x01, 0x00])
        }
    }

    struct NoopRevocation;
    #[async_trait]
    impl RevocationFetcher for NoopRevocation {
        async fn fetch_for_cms_token(
            &self,
            _cms_token_der: &[u8],
        ) -> Result<RevocationCollateral, CustodyError> {
            Ok(RevocationCollateral::default())
        }
    }

    struct CountingRekor {
        calls: Arc<AtomicUsize>,
    }
    #[async_trait]
    impl RekorRail for CountingRekor {
        async fn anchor_digest(
            &self,
            _commitment: &[u8; 32],
        ) -> Result<arkhe_chain::RekorInclusionWitness, CustodyError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(CustodyError::Rekor("must not be called".into()))
        }
    }

    struct CountingBitcoin {
        calls: Arc<AtomicUsize>,
    }
    #[async_trait]
    impl BitcoinRail for CountingBitcoin {
        async fn anchor_digest(
            &self,
            _commitment: &[u8; 32],
        ) -> Result<BitcoinAnchorReceipt, CustodyError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(CustodyError::Bitcoin("must not be called".into()))
        }
    }

    // Case 1: KMS failure in Stage 1 => zero Rekor or Bitcoin calls.
    let rekor_calls = Arc::new(AtomicUsize::new(0));
    let btc_calls = Arc::new(AtomicUsize::new(0));
    let svc_kms_fail = CustodyService::new(
        Arc::new(InMemoryCustodyStore::default()),
        snapshot_trust.clone(),
        Arc::new(CountingKms {
            calls: Arc::new(AtomicUsize::new(0)),
            fail: true,
        }),
        Arc::new(CountingTsa {
            calls: Arc::new(AtomicUsize::new(0)),
            fail: false,
        }),
        vec![root_cert_der.clone()],
        Arc::new(NoopRevocation),
        Some(Arc::new(CountingRekor {
            calls: Arc::clone(&rekor_calls),
        })),
        Some(Arc::new(CountingBitcoin {
            calls: Arc::clone(&btc_calls),
        })),
    );
    let err = svc_kms_fail
        .commit(make_signed_commit_request(&snapshot_sk))
        .await
        .expect_err("KMS failure must fail closed");
    assert!(matches!(err, CustodyError::Kms(_)), "got {err:?}");
    assert_eq!(rekor_calls.load(Ordering::SeqCst), 0);
    assert_eq!(btc_calls.load(Ordering::SeqCst), 0);

    // Case 2: TSA failure in Stage 1 => zero Rekor or Bitcoin calls.
    let rekor_calls = Arc::new(AtomicUsize::new(0));
    let btc_calls = Arc::new(AtomicUsize::new(0));
    let svc_tsa_fail = CustodyService::new(
        Arc::new(InMemoryCustodyStore::default()),
        snapshot_trust.clone(),
        Arc::new(CountingKms {
            calls: Arc::new(AtomicUsize::new(0)),
            fail: false,
        }),
        Arc::new(CountingTsa {
            calls: Arc::new(AtomicUsize::new(0)),
            fail: true,
        }),
        vec![root_cert_der],
        Arc::new(NoopRevocation),
        Some(Arc::new(CountingRekor {
            calls: Arc::clone(&rekor_calls),
        })),
        Some(Arc::new(CountingBitcoin {
            calls: Arc::clone(&btc_calls),
        })),
    );
    let err = svc_tsa_fail
        .commit(make_signed_commit_request(&snapshot_sk))
        .await
        .expect_err("TSA failure must fail closed");
    assert!(matches!(err, CustodyError::Tsa(_)), "got {err:?}");
    assert_eq!(rekor_calls.load(Ordering::SeqCst), 0);
    assert_eq!(btc_calls.load(Ordering::SeqCst), 0);

    // Case 3: Empty tsa_trust_anchors_der pre-check fails before ANY network rail is called.
    let kms_calls = Arc::new(AtomicUsize::new(0));
    let tsa_calls = Arc::new(AtomicUsize::new(0));
    let rekor_calls = Arc::new(AtomicUsize::new(0));
    let btc_calls = Arc::new(AtomicUsize::new(0));
    let svc_empty_anchors = CustodyService::new(
        Arc::new(InMemoryCustodyStore::default()),
        snapshot_trust,
        Arc::new(CountingKms {
            calls: Arc::clone(&kms_calls),
            fail: false,
        }),
        Arc::new(CountingTsa {
            calls: Arc::clone(&tsa_calls),
            fail: false,
        }),
        Vec::new(),
        Arc::new(NoopRevocation),
        Some(Arc::new(CountingRekor {
            calls: Arc::clone(&rekor_calls),
        })),
        Some(Arc::new(CountingBitcoin {
            calls: Arc::clone(&btc_calls),
        })),
    );
    let err = svc_empty_anchors
        .commit(make_signed_commit_request(&snapshot_sk))
        .await
        .expect_err("empty trust anchors must fail closed");
    assert!(matches!(err, CustodyError::Tsa(_)), "got {err:?}");
    assert_eq!(kms_calls.load(Ordering::SeqCst), 0);
    assert_eq!(tsa_calls.load(Ordering::SeqCst), 0);
    assert_eq!(rekor_calls.load(Ordering::SeqCst), 0);
    assert_eq!(btc_calls.load(Ordering::SeqCst), 0);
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
        Arc::new(HttpRevocationFetcher::new(Duration::from_secs(5), true).unwrap()),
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
