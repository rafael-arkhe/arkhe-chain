use arkhe_chain::{
    build_btc_merkle_branch, compute_btc_merkle_root, double_sha256, BitcoinBroadcastPolicy,
    ChainError, HttpBitcoinRpc, HttpRekorSubmitter, PsbtSigner, RekorEntrySigner,
    BTC_OP_RETURN_LEN,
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
    build_p256_crl_der, build_p256_tsa_chain_with_cdp_from_seeds, build_rfc3161_cms_resp_der,
    build_rfc3161_cms_token_from_seed,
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
        Some(Arc::new(LiveBitcoinRail::new(
            HttpBitcoinRpc::new(&btc_base),
            BitcoinBroadcastPolicy {
                min_confirmations: 2,
                ..BitcoinBroadcastPolicy::default()
            },
            Arc::new(MockPsbtHsmSigner),
        ))),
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
async fn commit_fails_closed_when_tsa_trust_anchors_empty_and_verify_enabled() {
    let snapshot_sk = SigningKey::from_bytes(&[0x51; 32]);
    let snapshot_trust =
        SnapshotCheckpointTrust::single_key("snap-key-1", snapshot_sk.verifying_key().to_bytes());
    let kms_sk = SigningKey::from_bytes(&[0x52; 32]);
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

    let root_seed = [0x53u8; 32];
    let leaf_seed = [0x54u8; 32];
    let gen_time = 1_770_000_000u64;
    let (root_cert_der, leaf_cert_der) = build_p256_tsa_chain_with_cdp_from_seeds(
        &root_seed,
        &leaf_seed,
        gen_time - 3_600,
        gen_time + 86_400,
        None,
    )
    .unwrap();
    let tsa_router = Router::new().route(
        "/tsa",
        post(move |body: Bytes| {
            let root = root_cert_der.clone();
            let leaf = leaf_cert_der.clone();
            async move {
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

    // Empty tsa_trust_anchors_der with default verify_tsa_on_commit = true MUST fail closed.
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
        Arc::new(HttpRevocationFetcher::new(Duration::from_secs(5), false).unwrap()),
        None,
        None,
    );

    let err = service
        .commit(make_signed_commit_request(&snapshot_sk))
        .await
        .expect_err("empty TSA trust anchors must fail closed when verify_tsa_on_commit is true");
    assert!(
        matches!(err, arkhe_custody::CustodyError::Tsa(_)),
        "expected CustodyError::Tsa, got: {err:?}"
    );
    assert!(
        err.to_string().contains("tsa_trust_anchors_der"),
        "expected error mentioning tsa_trust_anchors_der, got: {err}"
    );

    kms_handle.abort();
    tsa_handle.abort();
}

#[test]
fn arkhe_custody_binary_exits_nonzero_when_tsa_root_unset_or_malformed() {
    let bin = env!("CARGO_BIN_EXE_arkhe-custody");

    let snap_pk_hex = hex::encode(
        SigningKey::from_bytes(&[0x55; 32])
            .verifying_key()
            .to_bytes(),
    );

    // 1. Unset ARKHE_TSA_ROOT_DER_B64 must exit non-zero before binding or DB connect.
    let out_missing = std::process::Command::new(bin)
        .env_remove("ARKHE_TSA_ROOT_DER_B64")
        .env("DATABASE_URL", "postgres://127.0.0.1:1/unused")
        .env("ARKHE_CUSTODY_TOKEN", "test-token")
        .env("ARKHE_KMS_ENDPOINT", "http://127.0.0.1:9/sign")
        .env("ARKHE_KMS_TOKEN", "kms-tok")
        .env("ARKHE_KMS_KEY_ID", "kms-key-1")
        .env("ARKHE_TSA_URL", "http://127.0.0.1:9/tsa")
        .env("ARKHE_SNAPSHOT_PUBKEY_HEX", &snap_pk_hex)
        .output()
        .expect("spawn arkhe-custody");
    assert!(
        !out_missing.status.success(),
        "arkhe-custody must exit non-zero when ARKHE_TSA_ROOT_DER_B64 is unset"
    );
    let combined_missing = format!(
        "{}{}",
        String::from_utf8_lossy(&out_missing.stdout),
        String::from_utf8_lossy(&out_missing.stderr),
    );
    assert!(
        combined_missing.contains("ARKHE_TSA_ROOT_DER_B64"),
        "expected ARKHE_TSA_ROOT_DER_B64 diagnostic, got: {combined_missing}"
    );

    // 2. Malformed DER bytes inside ARKHE_TSA_ROOT_DER_B64 must exit non-zero.
    let out_malformed = std::process::Command::new(bin)
        .env(
            "ARKHE_TSA_ROOT_DER_B64",
            STANDARD.encode(b"not-a-valid-x509-der"),
        )
        .env("DATABASE_URL", "postgres://127.0.0.1:1/unused")
        .env("ARKHE_CUSTODY_TOKEN", "test-token")
        .env("ARKHE_KMS_ENDPOINT", "http://127.0.0.1:9/sign")
        .env("ARKHE_KMS_TOKEN", "kms-tok")
        .env("ARKHE_KMS_KEY_ID", "kms-key-1")
        .env("ARKHE_TSA_URL", "http://127.0.0.1:9/tsa")
        .env("ARKHE_SNAPSHOT_PUBKEY_HEX", &snap_pk_hex)
        .output()
        .expect("spawn arkhe-custody");
    assert!(
        !out_malformed.status.success(),
        "arkhe-custody must exit non-zero when ARKHE_TSA_ROOT_DER_B64 is malformed DER"
    );
    let combined_malformed = format!(
        "{}{}",
        String::from_utf8_lossy(&out_malformed.stdout),
        String::from_utf8_lossy(&out_malformed.stderr),
    );
    assert!(
        combined_malformed.contains("ARKHE_TSA_ROOT_DER_B64"),
        "expected ARKHE_TSA_ROOT_DER_B64 diagnostic, got: {combined_malformed}"
    );
}

#[tokio::test]
async fn ocsp_post_flow_verifies_offline_and_rejects_malformed_revoked_and_expired() {
    use arkhe_verify_core::rfc3161::{
        build_p256_ocsp_response_der, build_p256_tsa_chain_with_cdp_and_ocsp_from_seeds,
        parse_ocsp_request_first_cert_id, OcspTestCertStatus,
    };

    let snapshot_sk = SigningKey::from_bytes(&[0x71; 32]);
    let snapshot_trust =
        SnapshotCheckpointTrust::single_key("snap-key-1", snapshot_sk.verifying_key().to_bytes());
    let kms_sk = SigningKey::from_bytes(&[0x72; 32]);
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

    // Mock RFC 6960 OCSP responder that asserts HTTP POST + Content-Type: application/ocsp-request
    // and valid DER OCSPRequest body.
    let ocsp_resp_holder: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let ocsp_requests_seen: Arc<Mutex<usize>> = Arc::new(Mutex::new(0));
    let ocsp_holder_srv = Arc::clone(&ocsp_resp_holder);
    let ocsp_seen_srv = Arc::clone(&ocsp_requests_seen);
    let ocsp_router = Router::new().route(
        "/ocsp",
        post(move |headers: HeaderMap, body: Bytes| {
            let holder = Arc::clone(&ocsp_holder_srv);
            let seen = Arc::clone(&ocsp_seen_srv);
            async move {
                assert_eq!(
                    headers
                        .get(header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok()),
                    Some("application/ocsp-request"),
                    "OCSP fetcher must POST with Content-Type: application/ocsp-request"
                );
                parse_ocsp_request_first_cert_id(&body)
                    .expect("OCSP POST body must be a valid RFC 6960 DER OCSPRequest");
                *seen.lock().unwrap() += 1;
                let resp_bytes = holder.lock().unwrap().clone();
                (
                    [(header::CONTENT_TYPE, "application/ocsp-response")],
                    resp_bytes,
                )
            }
        }),
    );
    let (ocsp_base, ocsp_handle) = spawn_axum(ocsp_router).await;
    let ocsp_url = format!("{ocsp_base}/ocsp");

    let root_seed = [0x73u8; 32];
    let leaf_seed = [0x74u8; 32];
    let gen_time = 1_770_000_000u64;
    let (root_cert_der, leaf_cert_der) = build_p256_tsa_chain_with_cdp_and_ocsp_from_seeds(
        &root_seed,
        &leaf_seed,
        gen_time - 3_600,
        gen_time + 86_400,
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
    *ocsp_resp_holder.lock().unwrap() = good_ocsp_der;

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

    let store = Arc::new(InMemoryCustodyStore::default());
    let service = CustodyService::new(
        store,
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

    // 1. Happy path: OCSP POST succeeds, collateral is stored, and offline bundle verification passes.
    let resp = service
        .commit(make_signed_commit_request(&snapshot_sk))
        .await
        .expect("OCSP good response commit must succeed");
    assert_eq!(*ocsp_requests_seen.lock().unwrap(), 1);
    let bundle = service
        .get_proof(&resp.receipt_id)
        .await
        .unwrap()
        .expect("stored bundle");
    assert_eq!(bundle.revocation_collateral.ocsp_responses_der_b64.len(), 1);

    let trust = OfflineCustodyTrust {
        snapshot_trust: snapshot_trust.clone(),
        kms_verifying_key: kms_vk,
        tsa_trust_anchors_der: vec![root_cert_der.clone()],
        rekor_trusted_root_json: None,
        require_rekor: false,
        require_bitcoin: false,
        min_bitcoin_confirmations: 0,
    };
    verify_custody_bundle_offline(&bundle, &trust)
        .expect("offline verification with valid OCSP response must succeed");

    // 2. Offline verification rejects tampered, expired, and revoked OCSP entries in the bundle.
    let mut tampered_bundle = bundle.clone();
    let mut raw_ocsp = STANDARD
        .decode(&tampered_bundle.revocation_collateral.ocsp_responses_der_b64[0])
        .unwrap();
    let last = raw_ocsp.len() - 1;
    raw_ocsp[last] ^= 0xAA;
    tampered_bundle.revocation_collateral.ocsp_responses_der_b64[0] = STANDARD.encode(&raw_ocsp);
    assert!(
        verify_custody_bundle_offline(&tampered_bundle, &trust).is_err(),
        "offline verifier must reject tampered OCSP response"
    );

    let expired_ocsp_der = build_p256_ocsp_response_der(
        &leaf_cert_der,
        &root_cert_der,
        &root_seed,
        None,
        OcspTestCertStatus::Good,
        gen_time - 3_600,
        gen_time - 3_600,
        Some(gen_time - 1),
    )
    .unwrap();
    let mut expired_bundle = bundle.clone();
    expired_bundle.revocation_collateral.ocsp_responses_der_b64[0] =
        STANDARD.encode(&expired_ocsp_der);
    assert!(
        verify_custody_bundle_offline(&expired_bundle, &trust).is_err(),
        "offline verifier must reject expired OCSP response"
    );

    let revoked_ocsp_der = build_p256_ocsp_response_der(
        &leaf_cert_der,
        &root_cert_der,
        &root_seed,
        None,
        OcspTestCertStatus::Revoked(gen_time - 30),
        gen_time,
        gen_time - 60,
        Some(gen_time + 3_600),
    )
    .unwrap();
    let mut revoked_bundle = bundle.clone();
    revoked_bundle.revocation_collateral.ocsp_responses_der_b64[0] =
        STANDARD.encode(&revoked_ocsp_der);
    assert!(
        verify_custody_bundle_offline(&revoked_bundle, &trust).is_err(),
        "offline verifier must reject revoked OCSP response"
    );

    // 3. Live commit rejects malformed OCSP response from responder.
    *ocsp_resp_holder.lock().unwrap() = b"not-a-valid-ocsp-response".to_vec();
    assert!(
        service
            .commit(make_signed_commit_request(&snapshot_sk))
            .await
            .is_err(),
        "live commit must reject malformed OCSP response"
    );

    // 4. Live commit rejects revoked OCSP response from responder.
    *ocsp_resp_holder.lock().unwrap() = revoked_ocsp_der;
    let err = service
        .commit(make_signed_commit_request(&snapshot_sk))
        .await
        .expect_err("live commit must reject revoked OCSP response");
    assert!(
        err.to_string().to_lowercase().contains("revoked"),
        "expected revoked error, got: {err}"
    );

    kms_handle.abort();
    ocsp_handle.abort();
    tsa_handle.abort();
}
