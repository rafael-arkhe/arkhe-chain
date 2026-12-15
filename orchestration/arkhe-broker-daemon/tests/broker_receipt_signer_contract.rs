use arkhe_broker_daemon::kms::{
    BrokerReceiptSigner, HttpKmsBackend, InMemoryBrokerSigner, KmsHsmSigner, KmsSignerConfig,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

/// Parameterized contract test verifying any [`BrokerReceiptSigner`] implementation.
async fn assert_broker_receipt_signer_contract(
    signer: &dyn BrokerReceiptSigner,
    expected_public_key: [u8; 32],
    expected_key_id: Option<&str>,
) {
    assert_eq!(signer.key_id(), expected_key_id);
    assert_eq!(signer.public_key(), expected_public_key);

    let verifying_key = VerifyingKey::from_bytes(&signer.public_key())
        .expect("signer.public_key() must be a valid Ed25519 verifying key");
    assert!(!verifying_key.is_weak());

    let wrong_key = SigningKey::from_bytes(&[0xEEu8; 32]).verifying_key();

    let payloads: &[&[u8]] = &[
        b"",
        b"AKG:BROKER:RECEIPT:v1\0{\"action\":\"publish\",\"fence\":1}",
        &[0x00, 0xFF, 0x10, 0x7A, 0x42, 0x99],
    ];

    for payload in payloads {
        let sig_bytes = signer
            .sign(payload)
            .await
            .expect("signer.sign(payload) must succeed for valid payloads");
        let sig = Signature::from_bytes(&sig_bytes);

        verifying_key
            .verify_strict(payload, &sig)
            .expect("Ed25519 signature must verify strictly against signer.public_key()");

        let mut tampered = payload.to_vec();
        tampered.push(0x01);
        assert!(
            verifying_key.verify_strict(&tampered, &sig).is_err(),
            "signature must not verify against a tampered payload"
        );
        assert!(
            wrong_key.verify_strict(payload, &sig).is_err(),
            "signature must not verify against an unrelated public key"
        );
    }
}

/// Minimal in-process loopback HTTP/1.1 KMS mock server handling `POST /kms/sign`.
async fn spawn_mock_kms_server(
    kms_key: SigningKey,
) -> (
    String,
    Arc<AtomicUsize>,
    Arc<Mutex<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let sign_calls = Arc::new(AtomicUsize::new(0));
    let seen_key_ids = Arc::new(Mutex::new(Vec::new()));

    let calls_clone = sign_calls.clone();
    let ids_clone = seen_key_ids.clone();

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let kms_key = kms_key.clone();
            let calls = calls_clone.clone();
            let ids = ids_clone.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 32768];
                let Ok(n) = stream.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                let body_str = req.split("\r\n\r\n").nth(1).unwrap_or("{}");
                let body: Value = serde_json::from_str(body_str).unwrap_or(json!({}));

                let (status, resp_body) = match path {
                    "/kms/sign" => {
                        calls.fetch_add(1, Ordering::SeqCst);
                        if let Some(kid) = body["key_id"].as_str() {
                            ids.lock().unwrap().push(kid.to_owned());
                        }
                        let payload_hex = body["payload_hex"].as_str().unwrap_or("");
                        let payload = hex::decode(payload_hex).unwrap_or_default();
                        let sig = kms_key.sign(&payload);
                        (
                            "200 OK",
                            json!({ "signature_hex": hex::encode(sig.to_bytes()) }).to_string(),
                        )
                    }
                    _ => ("404 Not Found", json!({"error": "not found"}).to_string()),
                };

                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
            });
        }
    });

    (
        format!("http://{addr}/kms/sign"),
        sign_calls,
        seen_key_ids,
        handle,
    )
}

#[tokio::test(flavor = "current_thread")]
async fn contract_in_memory() {
    let key = SigningKey::from_bytes(&[0x31u8; 32]);
    let expected_pk = key.verifying_key().to_bytes();

    let unnamed = InMemoryBrokerSigner::new(key.clone());
    assert_broker_receipt_signer_contract(&unnamed, expected_pk, None).await;

    let named = InMemoryBrokerSigner::with_key_id("in-mem-test-key", key);
    assert_broker_receipt_signer_contract(&named, expected_pk, Some("in-mem-test-key")).await;
}

#[tokio::test(flavor = "current_thread")]
async fn contract_kms() {
    let kms_key = SigningKey::from_bytes(&[0x72u8; 32]);
    let expected_pk = kms_key.verifying_key().to_bytes();
    let (endpoint_url, sign_calls, seen_key_ids, server_task) =
        spawn_mock_kms_server(kms_key).await;

    // 1. Contract via KmsSignerConfig::build_signer()
    let cfg = KmsSignerConfig {
        endpoint_url: endpoint_url.clone(),
        key_id: "broker-kms-contract-key".into(),
        public_key_hex: hex::encode(expected_pk),
        bearer_token_env: None,
    };
    let configured_signer = cfg.build_signer().expect("valid KMS signer config");
    assert_broker_receipt_signer_contract(
        configured_signer.as_ref(),
        expected_pk,
        Some("broker-kms-contract-key"),
    )
    .await;

    // 2. Contract via direct KmsHsmSigner + HttpKmsBackend
    let backend = Arc::new(HttpKmsBackend::new(endpoint_url, None).expect("loopback KMS URL"));
    let direct_signer =
        KmsHsmSigner::new("broker-kms-direct-key", expected_pk, backend).expect("valid KMS signer");
    assert_broker_receipt_signer_contract(
        &direct_signer,
        expected_pk,
        Some("broker-kms-direct-key"),
    )
    .await;

    assert_eq!(
        sign_calls.load(Ordering::SeqCst),
        6,
        "mock KMS HTTP server must serve all 6 signing calls (3 payloads x 2 signers)"
    );
    let recorded_ids = seen_key_ids.lock().unwrap().clone();
    assert!(recorded_ids.iter().any(|k| k == "broker-kms-contract-key"));
    assert!(recorded_ids.iter().any(|k| k == "broker-kms-direct-key"));

    server_task.abort();
}

/// Loopback HTTP/1.1 keep-alive mock KMS server that counts accepted TCP
/// connections and total `/kms/sign` requests.
async fn spawn_keepalive_mock_kms_server(
    kms_key: SigningKey,
) -> (
    String,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted_connections = Arc::new(AtomicUsize::new(0));
    let sign_calls = Arc::new(AtomicUsize::new(0));

    let conns_clone = accepted_connections.clone();
    let calls_clone = sign_calls.clone();

    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            conns_clone.fetch_add(1, Ordering::SeqCst);
            let kms_key = kms_key.clone();
            let calls = calls_clone.clone();
            tokio::spawn(async move {
                let (reader, mut writer) = stream.into_split();
                let mut reader = BufReader::new(reader);
                loop {
                    let mut request_line = String::new();
                    match reader.read_line(&mut request_line).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                    let path = request_line
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/")
                        .to_owned();
                    let mut content_length = 0usize;
                    loop {
                        let mut line = String::new();
                        match reader.read_line(&mut line).await {
                            Ok(0) | Err(_) => return,
                            Ok(_) => {}
                        }
                        if line == "\r\n" || line == "\n" {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':') {
                            if k.eq_ignore_ascii_case("content-length") {
                                content_length = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    let mut body_buf = vec![0u8; content_length];
                    if reader.read_exact(&mut body_buf).await.is_err() {
                        break;
                    }
                    let body: Value = serde_json::from_slice(&body_buf).unwrap_or(json!({}));

                    let (status, resp_body) = match path.as_str() {
                        "/kms/sign" => {
                            calls.fetch_add(1, Ordering::SeqCst);
                            let payload_hex = body["payload_hex"].as_str().unwrap_or("");
                            let payload = hex::decode(payload_hex).unwrap_or_default();
                            let sig = kms_key.sign(&payload);
                            (
                                "200 OK",
                                json!({ "signature_hex": hex::encode(sig.to_bytes()) }).to_string(),
                            )
                        }
                        _ => ("404 Not Found", json!({"error": "not found"}).to_string()),
                    };

                    let response = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    if writer.write_all(response.as_bytes()).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    (
        format!("http://{addr}/kms/sign"),
        accepted_connections,
        sign_calls,
        handle,
    )
}

#[tokio::test(flavor = "current_thread")]
async fn contract_kms_reuses_keep_alive_connection() {
    let kms_key = SigningKey::from_bytes(&[0x93u8; 32]);
    let expected_pk = kms_key.verifying_key().to_bytes();
    let verifying_key = VerifyingKey::from_bytes(&expected_pk).expect("valid verifying key");
    let (endpoint_url, accepted_connections, sign_calls, server_task) =
        spawn_keepalive_mock_kms_server(kms_key).await;

    let cfg = KmsSignerConfig {
        endpoint_url,
        key_id: "broker-kms-keepalive-key".into(),
        public_key_hex: hex::encode(expected_pk),
        bearer_token_env: None,
    };
    let signer = cfg.build_signer().expect("valid KMS signer config");

    for i in 0..10u32 {
        let payload = format!("AKG:BROKER:RECEIPT:v1\0seq={i}");
        let sig_bytes = signer
            .sign(payload.as_bytes())
            .await
            .expect("sequential KMS signing must succeed");
        let sig = Signature::from_bytes(&sig_bytes);
        verifying_key
            .verify_strict(payload.as_bytes(), &sig)
            .expect("signature must verify strictly");
    }

    assert_eq!(sign_calls.load(Ordering::SeqCst), 10);
    assert_eq!(
        accepted_connections.load(Ordering::SeqCst),
        1,
        "pooled HttpKmsBackend must reuse a single keep-alive TCP connection across sequential signatures"
    );

    server_task.abort();
}
