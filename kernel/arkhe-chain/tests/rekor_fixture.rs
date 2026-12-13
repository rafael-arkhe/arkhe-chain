//! Offline verification of a committed public Rekor entry (no network in CI).

use arkhe_chain::{
    build_hashedrekord_submission, hashedrekord_sha256_digest, synthetic_witness_for_digest,
    verify_live_witness_rekor_log, verify_recorded_witness, witness_from_rekor_entry_json,
    ChainError, FileRekorWitnessStore, HttpRekorSubmitter, RekorSubmitter, RekorWitnessStore,
    DEFAULT_REKOR_BASE_URL, DEFAULT_REKOR_ORIGIN,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const ENTRY_JSON: &[u8] = include_bytes!("fixtures/rekor_entry_arkhe_verify_wasm.json");
const ENTRY_SHA256: &str = "d6c0acdb8eeb50555d28bdcc5c68ae11458e94af930c91d57cbd9674db13962c";

fn fixture_digest_matches() {
    let mut hasher = Sha256::new();
    hasher.update(ENTRY_JSON);
    let digest = format!("{:x}", hasher.finalize());
    assert_eq!(
        digest, ENTRY_SHA256,
        "fixture bytes must match committed digest"
    );
}

#[test]
fn committed_public_rekor_entry_merkle_and_checkpoint_offline() {
    fixture_digest_matches();
    let witness = witness_from_rekor_entry_json(
        &[0u8; 32],
        DEFAULT_REKOR_BASE_URL,
        DEFAULT_REKOR_ORIGIN,
        ENTRY_JSON,
    )
    .expect("parse fixture");
    let artifact = hashedrekord_sha256_digest(&witness.leaf_body).expect("hashedrekord digest");
    let mut bound = witness;
    bound.anchored_digest = artifact;
    // Strip SET so Merkle + checkpoint path is exercised without SET.
    bound.signed_entry_timestamp = None;
    verify_recorded_witness(&artifact, &bound).expect("merkle + checkpoint");
}

#[test]
fn committed_public_rekor_entry_with_set_offline() {
    fixture_digest_matches();
    let witness = witness_from_rekor_entry_json(
        &[0u8; 32],
        DEFAULT_REKOR_BASE_URL,
        DEFAULT_REKOR_ORIGIN,
        ENTRY_JSON,
    )
    .expect("parse fixture");
    let artifact = hashedrekord_sha256_digest(&witness.leaf_body).unwrap();
    let mut bound = witness;
    bound.anchored_digest = artifact;
    assert!(bound.signed_entry_timestamp.is_some());
    verify_recorded_witness(&artifact, &bound).expect("merkle + checkpoint + SET");
}

#[test]
fn fixture_with_forged_set_fails_closed() {
    fixture_digest_matches();
    let witness = witness_from_rekor_entry_json(
        &[0u8; 32],
        DEFAULT_REKOR_BASE_URL,
        DEFAULT_REKOR_ORIGIN,
        ENTRY_JSON,
    )
    .expect("parse fixture");
    let artifact = hashedrekord_sha256_digest(&witness.leaf_body).unwrap();
    let mut bound = witness;
    bound.anchored_digest = artifact;
    bound.signed_entry_timestamp = Some(STANDARD.encode([0u8; 72]));
    assert_eq!(
        verify_recorded_witness(&artifact, &bound),
        Err(ChainError::ExternalAnchorRekor("set-sig"))
    );
}

#[test]
fn set_canonical_payload_digest_is_stable() {
    fixture_digest_matches();
    let witness = witness_from_rekor_entry_json(
        &[0u8; 32],
        DEFAULT_REKOR_BASE_URL,
        DEFAULT_REKOR_ORIGIN,
        ENTRY_JSON,
    )
    .expect("parse");
    let body_b64 = witness.leaf_body_b64.as_deref().expect("body b64");
    let log_id = witness.log_id_hex.as_deref().expect("log id hex");
    let t = witness.integrated_time.expect("integrated");
    let idx = witness.entry_log_index.expect("entry log index") as i64;
    assert_eq!(idx, 3_456_086_791);
    assert_eq!(witness.log_index, 3_334_182_529);
    let canonical = format!(
        r#"{{"body":"{body_b64}","integratedTime":{t},"logID":"{}","logIndex":{idx}}}"#,
        log_id.to_ascii_lowercase()
    );
    let digest = hex::encode(Sha256::digest(canonical.as_bytes()));
    assert_eq!(
        digest, "361218e3cf73eb4ffa2e56ffe252520e0c7d11089f38da650b36678e9548bb6b",
        "SET canonical payload"
    );
}

#[test]
fn live_verification_rejects_synthetic_unsigned_witness() {
    let digest = [0x5Au8; 32];
    let synthetic = synthetic_witness_for_digest(&digest);
    // Synthetic leaf is not a hashedrekord JSON document.
    assert_eq!(
        verify_live_witness_rekor_log(&digest, &synthetic),
        Err(ChainError::ExternalAnchorRekor("body"))
    );
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> (String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).await.expect("read");
        assert!(n > 0, "unexpected EOF reading HTTP request");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let content_len = head
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.eq_ignore_ascii_case("content-length") {
                v.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    while buf.len() < header_end + content_len {
        let n = stream.read(&mut tmp).await.expect("read body");
        assert!(n > 0, "unexpected EOF reading HTTP body");
        buf.extend_from_slice(&tmp[..n]);
    }
    (head, buf[header_end..header_end + content_len].to_vec())
}

#[tokio::test]
async fn http_rekor_submitter_posts_digest_only_verifies_and_persists() {
    fixture_digest_matches();
    let fixture_witness = witness_from_rekor_entry_json(
        &[0u8; 32],
        DEFAULT_REKOR_BASE_URL,
        DEFAULT_REKOR_ORIGIN,
        ENTRY_JSON,
    )
    .expect("parse fixture");
    let expected_digest =
        hashedrekord_sha256_digest(&fixture_witness.leaf_body).expect("fixture digest");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let (head, body) = read_http_request(&mut stream).await;
        assert!(head.starts_with("POST /api/v1/log/entries "));
        let req_json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(req_json["apiVersion"], "0.0.1");
        assert_eq!(req_json["kind"], "hashedrekord");
        assert_eq!(req_json["spec"]["data"]["hash"]["algorithm"], "sha256");
        assert_eq!(
            req_json["spec"]["data"]["hash"]["value"],
            hex::encode(expected_digest)
        );
        // Ensure ONLY the digest + signature + publicKey are transmitted (no raw content).
        assert!(req_json["spec"]["data"].as_object().unwrap().len() == 1);
        assert!(req_json["spec"]["signature"]["content"].as_str().is_some());
        let pub_b64 = req_json["spec"]["signature"]["publicKey"]["content"]
            .as_str()
            .unwrap();
        let pub_pem = String::from_utf8(STANDARD.decode(pub_b64).unwrap()).unwrap();
        assert!(pub_pem.contains("BEGIN PUBLIC KEY"));

        let resp = format!(
            "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            ENTRY_JSON.len()
        );
        stream.write_all(resp.as_bytes()).await.expect("write head");
        stream.write_all(ENTRY_JSON).await.expect("write body");
    });

    let tmp_dir = std::env::temp_dir().join(format!(
        "arkhe-rekor-store-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let submitter = HttpRekorSubmitter::from_secret_bytes(
        format!("http://{addr}"),
        DEFAULT_REKOR_ORIGIN,
        &[0x11u8; 32],
    )
    .expect("submitter")
    .with_file_store(&tmp_dir);

    let witness = submitter
        .submit_digest(&expected_digest)
        .await
        .expect("submit and verify");
    server.await.expect("server");

    verify_live_witness_rekor_log(&expected_digest, &witness).expect("live verify");
    let store = FileRekorWitnessStore::new(&tmp_dir);
    let loaded = store
        .load(&expected_digest)
        .expect("load")
        .expect("persisted witness");
    assert_eq!(loaded, witness);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn http_rekor_submitter_handles_409_conflict_and_rejects_digest_mismatch() {
    fixture_digest_matches();
    let fixture_witness = witness_from_rekor_entry_json(
        &[0u8; 32],
        DEFAULT_REKOR_BASE_URL,
        DEFAULT_REKOR_ORIGIN,
        ENTRY_JSON,
    )
    .expect("parse fixture");
    let expected_digest =
        hashedrekord_sha256_digest(&fixture_witness.leaf_body).expect("fixture digest");

    // 1. 409 Conflict -> Location GET succeeds for matching digest.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (mut s1, _) = listener.accept().await.expect("accept post");
        let (h1, _) = read_http_request(&mut s1).await;
        assert!(h1.starts_with("POST /api/v1/log/entries "));
        let conflict = "HTTP/1.1 409 Conflict\r\nLocation: /api/v1/log/entries/existing-uuid\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        s1.write_all(conflict.as_bytes()).await.expect("write 409");

        let (mut s2, _) = listener.accept().await.expect("accept get");
        let (h2, _) = read_http_request(&mut s2).await;
        assert!(h2.starts_with("GET /api/v1/log/entries/existing-uuid "));
        let ok = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            ENTRY_JSON.len()
        );
        s2.write_all(ok.as_bytes()).await.expect("write 200");
        s2.write_all(ENTRY_JSON).await.expect("write body");
    });

    let submitter = HttpRekorSubmitter::from_secret_bytes(
        format!("http://{addr}"),
        DEFAULT_REKOR_ORIGIN,
        &[0x22u8; 32],
    )
    .expect("submitter");
    let witness = submitter
        .submit_checkpoint_digest(&expected_digest)
        .await
        .expect("409 conflict lookup should verify");
    server.await.expect("server");
    verify_live_witness_rekor_log(&expected_digest, &witness).expect("verify");

    // 2. Server returning an entry for a DIFFERENT digest fails closed.
    let listener2 = TcpListener::bind("127.0.0.1:0").await.expect("bind2");
    let addr2 = listener2.local_addr().expect("addr2");
    let server2 = tokio::spawn(async move {
        let (mut s, _) = listener2.accept().await.expect("accept");
        let _ = read_http_request(&mut s).await;
        let ok = format!(
            "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            ENTRY_JSON.len()
        );
        s.write_all(ok.as_bytes()).await.expect("write 201");
        s.write_all(ENTRY_JSON).await.expect("write body");
    });
    let submitter2 = HttpRekorSubmitter::from_secret_bytes(
        format!("http://{addr2}"),
        DEFAULT_REKOR_ORIGIN,
        &[0x33u8; 32],
    )
    .expect("submitter2");
    let mut wrong_digest = expected_digest;
    wrong_digest[0] ^= 0xFF;
    let err = submitter2
        .submit_checkpoint_digest(&wrong_digest)
        .await
        .expect_err("must reject mismatched digest in Rekor entry");
    server2.await.expect("server2");
    assert_eq!(err, ChainError::ExternalAnchorRekor("body-digest"));

    // Sanity check helper directly.
    let key = p256::ecdsa::SigningKey::from_slice(&[0x44u8; 32]).unwrap();
    let submission = build_hashedrekord_submission(&wrong_digest, &key).unwrap();
    assert_eq!(
        submission["spec"]["data"]["hash"]["value"],
        hex::encode(wrong_digest)
    );
}
