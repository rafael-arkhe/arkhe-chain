//! Testes consumidores da Fase 4A (P4):
//! - I-07 / P2P-AC16: cifragem AEAD client-side (XChaCha20-Poly1305) obrigatória antes do upload Kubo;
//! - I-08 / P2P-AC17: verificação estrita de `ciphertext_blake3` e `plaintext_blake3` na leitura;
//! - P2P-AC18: `FilecoinDealVerifierPort` permanece explicitamente FAIL_CLOSED (zero mocks) até a Fase 4B.

use arkhe_p2p::{
    ipfs::{
        AeadKey, EncryptedBlobDescriptor, EncryptedBlobEnvelope, FailClosedFilecoinDealVerifier,
        FilecoinDealVerificationRequest, FilecoinDealVerifierPort, IpfsKuboClient, IpfsKuboConfig,
        IpfsPinningPort, AEAD_ALGORITHM_XCHACHA20_POLY1305, ENVELOPE_VERSION_V1,
    },
    EndpointPolicy, Error, Limits,
};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

#[derive(Default)]
struct KuboServerState {
    stored_blobs: HashMap<String, Vec<u8>>,
    pinned_cids: Vec<String>,
    fail_pin_http_500: bool,
    omit_cid_from_pin_response: bool,
    corrupt_cat_bit: bool,
}

/// Extrai o payload binário do campo multipart/form-data enviado ao `/api/v0/add`.
fn extract_multipart_file_bytes(headers: &str, body: &[u8]) -> Option<Vec<u8>> {
    let boundary = headers.lines().find_map(|line| {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("content-type:") {
            let idx = lower.find("boundary=")?;
            Some(line[idx + "boundary=".len()..].trim().to_owned())
        } else {
            None
        }
    })?;

    let start_marker = format!("--{boundary}\r\n");
    let end_marker = format!("\r\n--{boundary}--");
    let start_pos = body
        .windows(start_marker.len())
        .position(|w| w == start_marker.as_bytes())?;
    let after_boundary = &body[start_pos + start_marker.len()..];
    let header_end = after_boundary.windows(4).position(|w| w == b"\r\n\r\n")?;
    let content_start = &after_boundary[header_end + 4..];
    let end_pos = content_start
        .windows(end_marker.len())
        .position(|w| w == end_marker.as_bytes())?;
    Some(content_start[..end_pos].to_vec())
}

async fn read_http_request(
    stream: &mut tokio::net::TcpStream,
) -> Option<(String, String, Vec<u8>)> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };

    let header_str = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let content_length: usize = header_str
        .lines()
        .find_map(|line| {
            let lower = line.to_ascii_lowercase();
            lower
                .strip_prefix("content-length:")
                .and_then(|v| v.trim().parse::<usize>().ok())
        })
        .unwrap_or(0);

    let mut body = raw[header_end + 4..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut buf).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&buf[..n]);
    }
    body.truncate(content_length);

    let request_line = header_str.lines().next()?.to_owned();
    Some((request_line, header_str, body))
}

async fn start_loopback_kubo_server(
    state: Arc<Mutex<KuboServerState>>,
) -> (Url, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let url = Url::parse(&format!("http://{addr}")).expect("valid url");

    let handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let Some((request_line, headers, body)) = read_http_request(&mut stream).await
                else {
                    return;
                };
                let target = request_line.split_whitespace().nth(1).unwrap_or("");

                let (status, content_type, resp_body): (&str, &str, Vec<u8>) =
                    if target.starts_with("/api/v0/add") {
                        if let Some(file_bytes) = extract_multipart_file_bytes(&headers, &body) {
                            let digest = blake3::hash(&file_bytes);
                            let cid = format!("bafk2-blake3-{}", hex::encode(digest.as_bytes()));
                            let mut guard = state.lock().expect("lock state");
                            guard.stored_blobs.insert(cid.clone(), file_bytes.clone());
                            let json = serde_json::json!({
                                "Name": "encrypted.bin",
                                "Hash": cid,
                                "Size": file_bytes.len().to_string(),
                            });
                            ("200 OK", "application/json", json.to_string().into_bytes())
                        } else {
                            (
                                "400 Bad Request",
                                "text/plain",
                                b"missing multipart file".to_vec(),
                            )
                        }
                    } else if target.starts_with("/api/v0/pin/add") {
                        let cid = Url::parse(&format!("http://localhost{target}"))
                            .ok()
                            .and_then(|u| {
                                u.query_pairs()
                                    .find(|(k, _)| k == "arg")
                                    .map(|(_, v)| v.into_owned())
                            })
                            .unwrap_or_default();

                        let mut guard = state.lock().expect("lock state");
                        if guard.fail_pin_http_500 {
                            (
                                "500 Internal Server Error",
                                "text/plain",
                                b"pinning daemon error".to_vec(),
                            )
                        } else if guard.omit_cid_from_pin_response {
                            (
                                "200 OK",
                                "application/json",
                                serde_json::json!({ "Pins": [] }).to_string().into_bytes(),
                            )
                        } else if guard.stored_blobs.contains_key(&cid) {
                            guard.pinned_cids.push(cid.clone());
                            (
                                "200 OK",
                                "application/json",
                                serde_json::json!({ "Pins": [cid] })
                                    .to_string()
                                    .into_bytes(),
                            )
                        } else {
                            ("404 Not Found", "text/plain", b"cid not found".to_vec())
                        }
                    } else if target.starts_with("/api/v0/cat") {
                        let cid = Url::parse(&format!("http://localhost{target}"))
                            .ok()
                            .and_then(|u| {
                                u.query_pairs()
                                    .find(|(k, _)| k == "arg")
                                    .map(|(_, v)| v.into_owned())
                            })
                            .unwrap_or_default();

                        let guard = state.lock().expect("lock state");
                        if let Some(mut bytes) = guard.stored_blobs.get(&cid).cloned() {
                            if guard.corrupt_cat_bit && !bytes.is_empty() {
                                bytes[0] ^= 0x01;
                            }
                            ("200 OK", "application/octet-stream", bytes)
                        } else {
                            ("404 Not Found", "text/plain", b"cid not found".to_vec())
                        }
                    } else {
                        ("404 Not Found", "text/plain", b"unknown endpoint".to_vec())
                    };

                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.write_all(&resp_body).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    (url, handle)
}

fn test_client(api_url: Url) -> IpfsKuboClient {
    IpfsKuboClient::new(IpfsKuboConfig {
        api_url,
        policy: EndpointPolicy {
            allow_cleartext_loopback: true,
        },
        limits: Limits {
            max_bytes: 1024 * 1024,
            deadline: Duration::from_secs(5),
        },
    })
    .expect("valid loopback kubo client")
}

/// Teste consumidor obrigatório (Guardrail Mecânico #1):
/// Falha imediatamente se a cifragem AEAD client-side, o pinning Kubo,
/// a verificação BLAKE3 (ciphertext/plaintext) ou o fail-closed do Filecoin forem removidos.
#[tokio::test]
async fn test_ipfs_roundtrip_enforces_aead_and_filecoin_fails_closed() {
    let state = Arc::new(Mutex::new(KuboServerState::default()));
    let (api_url, server_handle) = start_loopback_kubo_server(Arc::clone(&state)).await;
    let client = test_client(api_url);

    let key = AeadKey::new([0x42; 32]).expect("valid non-zero key");
    let plaintext = b"ARKHE-SENSITIVE-MODEL-SHARD-P4A-CONFIDENTIAL-PAYLOAD-0123456789";
    let aad = b"tenant:arkhe-p4a;shard:0";

    // 1. Upload cifrado + pinning confirmado em Kubo (I-07 / P2P-AC16).
    let pinned = client
        .upload_and_pin_plaintext(plaintext, &key, aad)
        .await
        .expect("encrypted upload and pin must succeed");

    assert!(pinned.receipt.pinned);
    assert_eq!(pinned.descriptor.version, ENVELOPE_VERSION_V1);
    assert_eq!(
        pinned.descriptor.algorithm,
        AEAD_ALGORITHM_XCHACHA20_POLY1305
    );
    assert_eq!(pinned.descriptor.plaintext_len, plaintext.len() as u64);
    assert_eq!(
        pinned.descriptor.plaintext_blake3,
        *blake3::hash(plaintext).as_bytes()
    );

    // 2. Confidencialidade (I-07): o nó IPFS Kubo NUNCA recebe o plaintext em claro.
    {
        let guard = state.lock().expect("lock state");
        let stored = guard
            .stored_blobs
            .get(&pinned.receipt.cid)
            .expect("ciphertext stored in Kubo");
        assert!(
            !stored.windows(plaintext.len()).any(|w| w == plaintext),
            "plaintext MUST NEVER appear in bytes uploaded to IPFS Kubo"
        );
        assert_eq!(
            *blake3::hash(stored).as_bytes(),
            pinned.descriptor.ciphertext_blake3
        );
        assert!(
            guard.pinned_cids.contains(&pinned.receipt.cid),
            "CID must be explicitly pinned via /api/v0/pin/add"
        );
    }

    // 3. Leitura verificada + decifragem AEAD (I-08 / P2P-AC17).
    let recovered = client
        .fetch_and_decrypt(&pinned.receipt.cid, &pinned.descriptor, &key)
        .await
        .expect("verified fetch and decrypt must succeed");
    assert_eq!(recovered, plaintext);

    // 4. Negativo I-08: corrupção de 1 bit no ciphertext servido pelo Kubo -> CiphertextBlake3Mismatch.
    {
        let mut guard = state.lock().expect("lock state");
        guard.corrupt_cat_bit = true;
    }
    let corrupted_err = client
        .fetch_and_decrypt(&pinned.receipt.cid, &pinned.descriptor, &key)
        .await
        .expect_err("1-bit ciphertext corruption must fail closed");
    assert!(
        matches!(corrupted_err, Error::CiphertextBlake3Mismatch),
        "expected CiphertextBlake3Mismatch, got {corrupted_err:?}"
    );
    {
        let mut guard = state.lock().expect("lock state");
        guard.corrupt_cat_bit = false;
    }

    // 5. Negativo I-07: chave incorreta -> AeadAuthenticationFailed.
    let wrong_key = AeadKey::new([0x99; 32]).expect("valid wrong key");
    let auth_err = client
        .fetch_and_decrypt(&pinned.receipt.cid, &pinned.descriptor, &wrong_key)
        .await
        .expect_err("wrong key must fail AEAD authentication");
    assert!(
        matches!(auth_err, Error::AeadAuthenticationFailed),
        "expected AeadAuthenticationFailed, got {auth_err:?}"
    );

    // 6. Negativo I-08: plaintext_blake3 adulterado no descritor -> PlaintextBlake3Mismatch.
    let mut bad_pt_descriptor: EncryptedBlobDescriptor = pinned.descriptor.clone();
    bad_pt_descriptor.plaintext_blake3[0] ^= 0x01;
    let pt_hash_err = client
        .fetch_and_decrypt(&pinned.receipt.cid, &bad_pt_descriptor, &key)
        .await
        .expect_err("tampered plaintext_blake3 must fail closed");
    assert!(
        matches!(pt_hash_err, Error::PlaintextBlake3Mismatch),
        "expected PlaintextBlake3Mismatch, got {pt_hash_err:?}"
    );

    // 7. P2P-AC18: FilecoinDealVerifierPort permanece explicitamente FAIL_CLOSED (zero mocks).
    let filecoin_verifier = FailClosedFilecoinDealVerifier;
    let cfg_err = filecoin_verifier
        .ensure_configured()
        .expect_err("Filecoin verifier must be unconfigured in Phase 4A");
    assert!(
        matches!(cfg_err, Error::FilecoinVerifierNotConfigured),
        "expected FilecoinVerifierNotConfigured, got {cfg_err:?}"
    );

    let deal_req = FilecoinDealVerificationRequest {
        cid: pinned.receipt.cid.clone(),
        deal_id: "f012345-deal-99".to_owned(),
        piece_cid: "baga6ea4seaqexamplepiececid".to_owned(),
    };
    let deal_err = filecoin_verifier
        .verify_deal(&deal_req)
        .expect_err("Filecoin deal verification must fail closed in Phase 4A");
    assert!(
        matches!(
            deal_err,
            Error::UnverifiedFilecoinDeal { ref deal_id, .. } if deal_id == "f012345-deal-99"
        ),
        "expected UnverifiedFilecoinDeal, got {deal_err:?}"
    );

    server_handle.abort();
}

#[tokio::test]
async fn test_kubo_pinning_failures_and_policy_enforced_fail_closed() {
    // Política de egress bloqueia HTTP claro fora de loopback.
    let bad_cfg = IpfsKuboConfig {
        api_url: Url::parse("http://example.com:5001").expect("url"),
        policy: EndpointPolicy::default(),
        limits: Limits {
            max_bytes: 1024,
            deadline: Duration::from_secs(2),
        },
    };
    assert!(matches!(
        IpfsKuboClient::new(bad_cfg),
        Err(Error::InvalidInput)
    ));

    // Chave zerada rejeitada em construção.
    assert!(matches!(AeadKey::new([0u8; 32]), Err(Error::InvalidInput)));

    let state = Arc::new(Mutex::new(KuboServerState {
        fail_pin_http_500: true,
        ..Default::default()
    }));
    let (api_url, server_handle) = start_loopback_kubo_server(Arc::clone(&state)).await;
    let client = test_client(api_url);
    let key = AeadKey::new([0x11; 32]).expect("key");

    // /api/v0/pin/add retornando HTTP 500 -> IpfsPinningFailed.
    let err = client
        .upload_and_pin_plaintext(b"payload", &key, b"")
        .await
        .expect_err("HTTP 500 on pin/add must fail closed");
    assert!(matches!(err, Error::IpfsPinningFailed(_)));

    // /api/v0/pin/add retornando 200 sem o CID em Pins -> IpfsPinningFailed.
    {
        let mut guard = state.lock().expect("lock");
        guard.fail_pin_http_500 = false;
        guard.omit_cid_from_pin_response = true;
    }
    let err_missing_pin = client
        .upload_and_pin_plaintext(b"payload", &key, b"")
        .await
        .expect_err("missing CID in Pins response must fail closed");
    assert!(matches!(err_missing_pin, Error::IpfsPinningFailed(_)));

    server_handle.abort();
}

#[test]
fn test_deterministic_xchacha20_poly1305_envelope_parity_vector() {
    // Vetor determinístico compartilhado com `@arkhe/omninode-client-js`
    // para garantir paridade bit-a-bit entre Rust e TypeScript.
    let key_bytes: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_add(1));
    let nonce_bytes: [u8; 24] = std::array::from_fn(|i| (i as u8).wrapping_add(0x10));
    let key = AeadKey::new(key_bytes).expect("key");
    let plaintext = b"arkhe-p4a-rust-js-aead-parity-vector";
    let aad = b"arkhe-aad-v1";

    let envelope =
        EncryptedBlobEnvelope::seal_with_nonce(plaintext, &key, nonce_bytes, aad).expect("seal");
    let opened = envelope.open(&key).expect("open");
    assert_eq!(opened, plaintext);

    // Vetor de ciphertext e digests conferidos bit-a-bit contra `@arkhe/omninode-client-js`.
    assert_eq!(
        hex::encode(&envelope.ciphertext),
        "693f120a6e52833b472472e0649c7411122696401732407916904f390ddcf945fc0aa855617af7d13dee45840aafdf062af5bbd6"
    );
    assert_eq!(
        hex::encode(envelope.ciphertext_blake3),
        "ea10da9d856b7098a6f505a97a44e0ef071fd366335c537aca058cbac8d90915"
    );
    assert_eq!(
        hex::encode(envelope.plaintext_blake3),
        "f7e038adae3543137735c5f45a6d2ddfcc9e7cfaf0802295bd687f4a9a1de2f4"
    );
    assert_eq!(envelope.ciphertext.len(), plaintext.len() + 16);
}
