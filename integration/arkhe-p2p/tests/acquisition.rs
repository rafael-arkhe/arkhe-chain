use arkhe_p2p::{
    discovery::{Candidate, NostrDiscovery},
    transport::{BlossomTransport, TraceHeaders},
    verify::{DualVerifier, ExpectedDigests},
    EndpointPolicy, Error, Limits,
};
use futures_util::{SinkExt, StreamExt};
use nostr::{Event, EventBuilder, Keys, Kind, Tag};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tokio_tungstenite::{accept_async, tungstenite::Message};
use url::Url;

const POLICY: EndpointPolicy = EndpointPolicy {
    allow_cleartext_loopback: true,
};
fn limits(max: usize) -> Limits {
    Limits {
        max_bytes: max,
        deadline: Duration::from_secs(3),
    }
}
fn expected(bytes: &[u8]) -> ExpectedDigests {
    ExpectedDigests {
        sha256: Sha256::digest(bytes).into(),
        blake3: *blake3::hash(bytes).as_bytes(),
    }
}
fn candidate(url: Url, digests: ExpectedDigests) -> Candidate {
    Candidate {
        url,
        sha256: digests.sha256,
        mime: None,
        publisher: None,
    }
}
async fn http(bytes: Vec<u8>, status: &str, header_len: Option<usize>) -> Url {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let status = status.to_owned();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0; 4096];
        let _ = socket.read(&mut request).await;
        let header = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            header_len.unwrap_or(bytes.len())
        );
        let _ = socket.write_all(header.as_bytes()).await;
        let _ = socket.write_all(&bytes).await;
    });
    base
}
fn signed(url: &Url, digest: ExpectedDigests) -> Event {
    let keys = Keys::generate();
    EventBuilder::new(Kind::from(1063), "synthetic local test")
        .tags([
            Tag::parse(["x", &hex::encode(digest.sha256)]).unwrap(),
            Tag::parse(["url", url.as_str()]).unwrap(),
            Tag::parse(["m", "application/json"]).unwrap(),
        ])
        .sign_with_keys(&keys)
        .unwrap()
}
async fn relay(events: Vec<Value>, stall: bool) -> Url {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = Url::parse(&format!("ws://{}/", listener.local_addr().unwrap())).unwrap();
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut ws = accept_async(socket).await.unwrap();
        let request = ws.next().await.unwrap().unwrap();
        let req: Value = serde_json::from_str(request.to_text().unwrap()).unwrap();
        assert_eq!(req[0], "REQ");
        assert_eq!(req[2]["kinds"][0], 1063);
        assert!(req[2]["#x"][0].as_str().is_some_and(|s| s.len() == 64));
        if stall {
            tokio::time::sleep(Duration::from_secs(2)).await;
            return;
        }
        for event in events {
            if ws
                .send(Message::Text(
                    json!(["EVENT", "arkhe-lookup", event]).to_string().into(),
                ))
                .await
                .is_err()
            {
                return;
            }
        }
        let _ = ws
            .send(Message::Text(
                json!(["EOSE", "arkhe-lookup"]).to_string().into(),
            ))
            .await;
    });
    url
}

#[tokio::test]
async fn dual_verification_accepts_exact_bytes_and_empty_content() {
    for bytes in [b"".as_slice(), b"synthetic evidence", &[7u8; 40000]] {
        let verified = DualVerifier::new(expected(bytes), limits(40000))
            .unwrap()
            .verify(bytes)
            .await
            .unwrap();
        assert_eq!(verified.bytes(), bytes);
        assert_eq!(verified.digests().blake3, expected(bytes).blake3);
    }
}

#[tokio::test]
async fn correct_sha_wrong_blake_is_rejected() {
    let bytes = b"data";
    let mut digests = expected(bytes);
    digests.blake3 = [0; 32];
    assert!(matches!(
        DualVerifier::new(digests, limits(4))
            .unwrap()
            .verify(&bytes[..])
            .await,
        Err(Error::Blake3Mismatch)
    ));
}

#[tokio::test]
async fn correct_blake_wrong_sha_is_rejected() {
    let bytes = b"data";
    let mut digests = expected(bytes);
    digests.sha256 = [0; 32];
    assert!(matches!(
        DualVerifier::new(digests, limits(4))
            .unwrap()
            .verify(&bytes[..])
            .await,
        Err(Error::Sha256Mismatch)
    ));
}

#[tokio::test]
async fn truncation_corruption_and_limit_are_rejected() {
    let verifier = DualVerifier::new(expected(b"data"), limits(4)).unwrap();
    assert!(verifier.verify(&b"dat"[..]).await.is_err());
    assert!(verifier.verify(&b"date"[..]).await.is_err());
    assert!(matches!(
        verifier.verify(&b"data!"[..]).await,
        Err(Error::TooLarge)
    ));
}

#[tokio::test]
async fn stalled_stream_expires() {
    let (reader, _writer) = tokio::io::duplex(32);
    let verifier = DualVerifier::new(
        expected(b"data"),
        Limits {
            max_bytes: 32,
            deadline: Duration::from_millis(20),
        },
    )
    .unwrap();
    assert!(matches!(verifier.verify(reader).await, Err(Error::Timeout)));
}

#[tokio::test]
async fn blossom_download_is_verified_with_same_contract_as_local_source() {
    let bytes = b"synthetic data";
    let digests = expected(bytes);
    let base = http(bytes.to_vec(), "200 OK", None).await;
    let transport = BlossomTransport::new(vec![base.clone()], POLICY).unwrap();
    let c = candidate(base.join(&hex::encode(digests.sha256)).unwrap(), digests);
    let local = DualVerifier::new(digests, limits(100))
        .unwrap()
        .verify(&bytes[..])
        .await
        .unwrap();
    assert_eq!(
        transport
            .fetch(&c, digests, limits(100))
            .await
            .unwrap()
            .bytes(),
        local.bytes()
    );
}

#[tokio::test]
async fn bad_http_status_partial_response_and_size_are_not_accepted() {
    for status in [
        "404 Not Found",
        "500 Internal Server Error",
        "206 Partial Content",
        "302 Found",
    ] {
        let d = expected(b"data");
        let base = http(b"data".to_vec(), status, None).await;
        let c = candidate(base.join(&hex::encode(d.sha256)).unwrap(), d);
        let t = BlossomTransport::new(vec![base], POLICY).unwrap();
        assert!(matches!(
            t.fetch(&c, d, limits(4)).await,
            Err(Error::HttpStatus(_))
        ));
    }
    let d = expected(b"data");
    let base = http(b"data".to_vec(), "200 OK", Some(100)).await;
    let c = candidate(base.join(&hex::encode(d.sha256)).unwrap(), d);
    let t = BlossomTransport::new(vec![base], POLICY).unwrap();
    assert!(matches!(
        t.fetch(&c, d, limits(4)).await,
        Err(Error::TooLarge)
    ));
}

#[tokio::test]
async fn disallowed_origin_credentials_and_wrong_locator_are_rejected_before_network() {
    let d = expected(b"data");
    let t = BlossomTransport::new(
        vec![Url::parse("https://cdn.example/").unwrap()],
        EndpointPolicy::default(),
    )
    .unwrap();
    for url in [
        format!("https://other.example/{}", hex::encode(d.sha256)),
        format!(
            "https://name:password@cdn.example/{}",
            hex::encode(d.sha256)
        ),
        "https://cdn.example/not-a-digest".into(),
    ] {
        assert!(matches!(
            t.fetch(&candidate(Url::parse(&url).unwrap(), d), d, limits(100))
                .await,
            Err(Error::InvalidInput)
        ));
    }
    for disallowed_loopback in ["http://127.0.0.1/", "https://127.0.0.1/"] {
        assert!(
            BlossomTransport::new(
                vec![Url::parse(disallowed_loopback).unwrap()],
                EndpointPolicy::default()
            )
            .is_err(),
            "EndpointPolicy::default deve rejeitar origem loopback: {disallowed_loopback}"
        );
    }

    for forbidden_origin in [
        "https://169.254.169.254/",
        "https://10.0.0.1/",
        "https://172.16.0.1/",
        "https://192.168.1.1/",
        "https://100.64.0.1/",
        "https://[fc00::1]/",
        "https://[fe80::1]/",
        "https://[fd00:ec2::254]/",
        "https://[::ffff:10.0.0.1]/",
        "https://[::ffff:169.254.169.254]/",
        "https://metadata.google.internal/",
        "https://metadata.aws.internal/",
        "https://metadata.azure.internal/",
    ] {
        let origin = Url::parse(forbidden_origin).unwrap();
        assert!(
            BlossomTransport::new(vec![origin.clone()], EndpointPolicy::default()).is_err(),
            "BlossomTransport estrito deve rejeitar origem SSRF: {forbidden_origin}"
        );
        assert!(
            BlossomTransport::new(vec![origin], POLICY).is_err(),
            "BlossomTransport com loopback habilitado ainda deve rejeitar origem SSRF: {forbidden_origin}"
        );
    }
}

#[tokio::test]
async fn fallback_rejects_poisoned_source_then_accepts_second_and_empty_is_incomplete() {
    let d = expected(b"data");
    let bad = http(b"evil".to_vec(), "200 OK", None).await;
    let good = http(b"data".to_vec(), "200 OK", None).await;
    let candidates = [
        candidate(bad.join(&hex::encode(d.sha256)).unwrap(), d),
        candidate(good.join(&hex::encode(d.sha256)).unwrap(), d),
    ];
    let t = BlossomTransport::new(vec![bad, good], POLICY).unwrap();
    assert_eq!(
        t.acquire(&candidates, d, limits(100))
            .await
            .unwrap()
            .bytes(),
        b"data"
    );
    assert_eq!(
        t.acquire(&[], d, limits(100)).await.unwrap_err().attempts,
        0
    );
}

#[tokio::test]
async fn discovery_verifies_signatures_hash_binding_deduplicates_and_composes_with_fetch() {
    let d = expected(b"data");
    let base = http(b"data".to_vec(), "200 OK", None).await;
    let url = base.join(&hex::encode(d.sha256)).unwrap();
    let event = serde_json::to_value(signed(&url, d)).unwrap();
    let mut forged = event.clone();
    forged["content"] = json!("tampered");
    let wrong_hash = serde_json::to_value(signed(&url, expected(b"other"))).unwrap();
    let relay = relay(vec![forged, wrong_hash, event.clone(), event], false).await;
    let discovery =
        NostrDiscovery::new(vec![relay], POLICY, Duration::from_secs(3), 10, 4).unwrap();
    let observation = discovery.lookup(d.sha256).await;
    assert_eq!(observation.candidates.len(), 1);
    assert_eq!(observation.rejected_events, 2);
    assert_eq!(observation.relay_eose.len(), 1);
    let t = BlossomTransport::new(vec![base], POLICY).unwrap();
    assert_eq!(
        t.acquire(&observation.candidates, d, limits(100))
            .await
            .unwrap()
            .bytes(),
        b"data"
    );
}

#[tokio::test]
async fn relay_timeout_empty_response_and_candidate_budget_are_observations_not_absence() {
    let d = expected(b"data");
    let slow = relay(vec![], true).await;
    let empty = relay(vec![], false).await;
    let discovery =
        NostrDiscovery::new(vec![slow, empty], POLICY, Duration::from_millis(400), 10, 2).unwrap();
    let result = discovery.lookup(d.sha256).await;
    assert!(result.candidates.is_empty());
    assert!(!result.diagnostics.is_empty());
    assert_eq!(result.relay_eose.len(), 1);
    let url = Url::parse(&format!("https://cdn.example/{}", hex::encode(d.sha256))).unwrap();
    let r = relay(vec![serde_json::to_value(signed(&url, d)).unwrap()], false).await;
    let result = NostrDiscovery::new(vec![r], POLICY, Duration::from_secs(2), 4, 1)
        .unwrap()
        .lookup(d.sha256)
        .await;
    assert_eq!(result.candidates.len(), 1);
    assert!(!result.diagnostics.is_empty());
}

#[test]
fn configuration_rejects_unbounded_or_zero_budgets() {
    assert!(DualVerifier::new(expected(b""), limits(0)).is_err());
    assert!(DualVerifier::new(expected(b""), limits(16 * 1024 * 1024 + 1)).is_err());
    assert!(NostrDiscovery::new(vec![], POLICY, Duration::from_secs(1), 10, 2).is_err());
}

#[tokio::test]
async fn acquired_dataset_feeds_existing_e02_cli_without_modifying_frozen_inputs() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let smoke = root.join("docs/evidence/2026-10-23-e02-devnet-smoke");
    let bytes = std::fs::read(smoke.join("dataset.json")).unwrap();
    let digests = expected(&bytes);
    // Pinned independently of Nostr metadata and the HTTP response.
    assert_eq!(
        hex::encode(digests.blake3),
        "022fe7a7311d8e1834f39f4ca4a9de6bc8d8c4f6c5c97ce792c1259768fdcfa8"
    );
    let base = http(bytes.clone(), "200 OK", None).await;
    let url = base.join(&hex::encode(digests.sha256)).unwrap();
    let relay = relay(
        vec![serde_json::to_value(signed(&url, digests)).unwrap()],
        false,
    )
    .await;
    let discovery = NostrDiscovery::new(vec![relay], POLICY, Duration::from_secs(3), 8, 4).unwrap();
    let observation = discovery.lookup(digests.sha256).await;
    let transport = BlossomTransport::new(vec![base], POLICY).unwrap();
    let blob = transport
        .acquire(&observation.candidates, digests, limits(16 * 1024 * 1024))
        .await
        .unwrap();
    assert_eq!(blob.bytes(), bytes);
    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("arkhe-p2p-e02-{}-{suffix}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let dataset = dir.join("dataset.json");
    std::fs::write(&dataset, blob.bytes()).unwrap();
    let output = std::process::Command::new("node")
        .arg(root.join("scripts/e02_verify.mjs"))
        .arg("--receipt")
        .arg(smoke.join("ref.json"))
        .arg("--anchor")
        .arg(smoke.join("anchor.json"))
        .arg("--dataset")
        .arg(&dataset)
        .output();
    std::fs::remove_file(dataset).unwrap();
    std::fs::remove_dir(dir).unwrap();
    let output = output.expect("Node must be installed for the E02 composition test");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["outcome"], "VERIFIED");
    assert!(result["observation_warning"]
        .as_str()
        .unwrap()
        .contains("não autentica recibos RPC"));
    assert_eq!(std::fs::read(smoke.join("dataset.json")).unwrap(), bytes);
}

#[tokio::test]
async fn hostile_relay_cannot_starve_honest_relay_in_lookup() {
    let bytes = b"honest-block-payload";
    let digests = expected(bytes);
    let honest_origin = http(bytes.to_vec(), "200 OK", None).await;
    let honest_url = honest_origin.join(&hex::encode(digests.sha256)).unwrap();

    // Relay 0 floods invalid events exceeding max_events (4) to try exhausting the budget.
    let hostile_events: Vec<Value> = (0..10).map(|i| json!({"bad": i})).collect();
    let hostile_relay = relay(hostile_events, false).await;

    // Relay 1 serves one valid signed event.
    let honest_event = serde_json::to_value(signed(&honest_url, digests)).unwrap();
    let honest_relay = relay(vec![honest_event], false).await;

    let discovery = NostrDiscovery::new(
        vec![hostile_relay, honest_relay.clone()],
        POLICY,
        Duration::from_secs(2),
        4,
        2,
    )
    .unwrap();

    let obs = discovery.lookup(digests.sha256).await;
    assert_eq!(obs.candidates.len(), 1);
    assert_eq!(obs.candidates[0].url, honest_url);
    assert!(obs.relay_eose.contains(&honest_relay.to_string()));
    assert!(obs.rejected_events > 0);
}

#[tokio::test]
async fn trusted_publisher_allowlist_filters_untrusted_events() {
    let bytes = b"allowlist-payload";
    let digests = expected(bytes);
    let origin = http(bytes.to_vec(), "200 OK", None).await;
    let trusted_url = origin
        .join(&format!("{}.bin", hex::encode(digests.sha256)))
        .unwrap();
    let untrusted_url = origin.join(&hex::encode(digests.sha256)).unwrap();

    let trusted_keys = Keys::generate();
    let untrusted_keys = Keys::generate();

    let make_event = |keys: &Keys, url: &Url| {
        EventBuilder::new(Kind::from(1063), "publisher filter test")
            .tags([
                Tag::parse(["x", &hex::encode(digests.sha256)]).unwrap(),
                Tag::parse(["url", url.as_str()]).unwrap(),
                Tag::parse(["m", "application/octet-stream"]).unwrap(),
            ])
            .sign_with_keys(keys)
            .unwrap()
    };

    let ev_untrusted = serde_json::to_value(make_event(&untrusted_keys, &untrusted_url)).unwrap();
    let ev_trusted = serde_json::to_value(make_event(&trusted_keys, &trusted_url)).unwrap();
    let r = relay(vec![ev_untrusted, ev_trusted], false).await;

    let discovery = NostrDiscovery::new(vec![r], POLICY, Duration::from_secs(2), 16, 4)
        .unwrap()
        .with_trusted_publishers([trusted_keys.public_key().to_hex()])
        .unwrap();

    let obs = discovery.lookup(digests.sha256).await;
    assert_eq!(obs.candidates.len(), 1);
    assert_eq!(obs.candidates[0].url, trusted_url);
    assert_eq!(
        obs.candidates[0].publisher.as_deref(),
        Some(trusted_keys.public_key().to_hex().as_str())
    );
    assert_eq!(obs.rejected_events, 1);
}

#[tokio::test]
async fn fetch_block_fails_over_to_second_origin_when_primary_fails() {
    let bytes = b"verified-fallback-block";
    let digests = expected(bytes);

    // Primary returns HTTP 500 -> should fail over to origins[1]
    let bad_http = http(
        b"internal error".to_vec(),
        "500 Internal Server Error",
        None,
    )
    .await;
    let good_origin = http(bytes.to_vec(), "200 OK", None).await;
    let transport = BlossomTransport::new(vec![bad_http, good_origin], POLICY).unwrap();
    let fetched = transport
        .fetch_block(digests.sha256, limits(1024))
        .await
        .unwrap();
    assert_eq!(fetched, bytes);

    // Primary returns corrupted bytes (SHA-256 mismatch) -> should fail over to origins[1]
    let corrupt_origin = http(b"corrupted-bytes".to_vec(), "200 OK", None).await;
    let good_origin2 = http(bytes.to_vec(), "200 OK", None).await;
    let transport2 = BlossomTransport::new(vec![corrupt_origin, good_origin2], POLICY).unwrap();
    let fetched2 = transport2
        .fetch_block(digests.sha256, limits(1024))
        .await
        .unwrap();
    assert_eq!(fetched2, bytes);
}

async fn http_capturing_header_map(
    bytes: Vec<u8>,
    status: &str,
) -> (Url, Arc<Mutex<Vec<HashMap<String, String>>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let status = status.to_owned();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_task = Arc::clone(&captured);
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        while !raw.windows(4).any(|w| w == b"\r\n\r\n") && raw.len() < 16 * 1024 {
            match socket.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => raw.extend_from_slice(&buf[..n]),
            }
        }
        let text = String::from_utf8_lossy(&raw);
        let mut headers = HashMap::new();
        for line in text.lines().skip(1) {
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        captured_task.lock().unwrap().push(headers);
        let header = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            bytes.len()
        );
        let _ = socket.write_all(header.as_bytes()).await;
        let _ = socket.write_all(&bytes).await;
    });
    (base, captured)
}

#[tokio::test]
async fn fetch_block_forwards_explicit_traceparent_header() {
    let bytes = b"traced-blossom-block-payload";
    let digests = expected(bytes);
    let traceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let tracestate = "rojo=00f067aa0ba902b7,congo=t61rcWkgMzE";
    let trace = TraceHeaders::new(traceparent)
        .unwrap()
        .with_tracestate(tracestate)
        .unwrap();

    // 1. fetch_block_with_headers propaga traceparent e tracestate na origem primária.
    let (origin, captured) = http_capturing_header_map(bytes.to_vec(), "200 OK").await;
    let transport = BlossomTransport::new(vec![origin], POLICY).unwrap();
    let fetched = transport
        .fetch_block_with_headers(digests.sha256, limits(1024), Some(&trace))
        .await
        .unwrap();
    assert_eq!(fetched, bytes);
    {
        let requests = captured.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].get("traceparent").map(String::as_str),
            Some(traceparent),
            "fetch_block_with_headers deve encaminhar traceparent explícito"
        );
        assert_eq!(
            requests[0].get("tracestate").map(String::as_str),
            Some(tracestate),
            "fetch_block_with_headers deve encaminhar tracestate explícito"
        );
    }

    // 2. Failover/hedged em fetch_block_with_headers propaga os cabeçalhos W3C para todas as origens.
    let (failing_origin, captured_primary) =
        http_capturing_header_map(b"unavailable".to_vec(), "500 Internal Server Error").await;
    let (fallback_origin, captured_secondary) =
        http_capturing_header_map(bytes.to_vec(), "200 OK").await;
    let failover_transport =
        BlossomTransport::new(vec![failing_origin, fallback_origin], POLICY).unwrap();
    let fetched_failover = failover_transport
        .fetch_block_with_headers(digests.sha256, limits(1024), Some(&trace))
        .await
        .unwrap();
    assert_eq!(fetched_failover, bytes);
    for (label, cap) in [
        ("origem primária", &captured_primary),
        ("origem secundária (failover)", &captured_secondary),
    ] {
        let requests = cap.lock().unwrap();
        assert_eq!(requests.len(), 1, "{label} deve receber 1 requisição");
        assert_eq!(
            requests[0].get("traceparent").map(String::as_str),
            Some(traceparent),
            "{label} deve receber traceparent W3C"
        );
        assert_eq!(
            requests[0].get("tracestate").map(String::as_str),
            Some(tracestate),
            "{label} deve receber tracestate W3C"
        );
    }

    // 3. fetch_with_headers e acquire_with_headers propagam os cabeçalhos W3C.
    let (fetch_origin, captured_fetch) = http_capturing_header_map(bytes.to_vec(), "200 OK").await;
    let fetch_transport = BlossomTransport::new(vec![fetch_origin.clone()], POLICY).unwrap();
    let cand = candidate(
        fetch_origin.join(&hex::encode(digests.sha256)).unwrap(),
        digests,
    );
    let blob = fetch_transport
        .fetch_with_headers(&cand, digests, limits(1024), Some(&trace))
        .await
        .unwrap();
    assert_eq!(blob.bytes(), bytes);
    {
        let requests = captured_fetch.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].get("traceparent").map(String::as_str),
            Some(traceparent)
        );
        assert_eq!(
            requests[0].get("tracestate").map(String::as_str),
            Some(tracestate)
        );
    }

    let (acq_origin, captured_acq) = http_capturing_header_map(bytes.to_vec(), "200 OK").await;
    let acq_transport = BlossomTransport::new(vec![acq_origin.clone()], POLICY).unwrap();
    let acq_cand = candidate(
        acq_origin.join(&hex::encode(digests.sha256)).unwrap(),
        digests,
    );
    let acq_blob = acq_transport
        .acquire_with_headers(&[acq_cand], digests, limits(1024), Some(&trace))
        .await
        .unwrap();
    assert_eq!(acq_blob.bytes(), bytes);
    {
        let requests = captured_acq.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].get("traceparent").map(String::as_str),
            Some(traceparent)
        );
        assert_eq!(
            requests[0].get("tracestate").map(String::as_str),
            Some(tracestate)
        );
    }

    // 4. Sem TraceHeaders (None), nenhum cabeçalho W3C é adicionado.
    let (plain_origin, captured_plain) = http_capturing_header_map(bytes.to_vec(), "200 OK").await;
    let plain_transport = BlossomTransport::new(vec![plain_origin], POLICY).unwrap();
    let plain = plain_transport
        .fetch_block(digests.sha256, limits(1024))
        .await
        .unwrap();
    assert_eq!(plain, bytes);
    {
        let requests = captured_plain.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert!(!requests[0].contains_key("traceparent"));
        assert!(!requests[0].contains_key("tracestate"));
    }
}

#[test]
fn trace_headers_rejects_malformed_or_injected_values() {
    for bad_traceparent in [
        "",
        "invalid",
        // Versão inválida
        "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        // trace-id só de zeros
        "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
        // parent-id só de zeros
        "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
        // Hex maiúsculo não conforme W3C
        "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
        // Injeção CRLF
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\nX-Injected: 1",
    ] {
        assert!(
            matches!(TraceHeaders::new(bad_traceparent), Err(Error::InvalidInput)),
            "TraceHeaders::new deve rejeitar traceparent inválido: {bad_traceparent:?}"
        );
    }

    let valid_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let oversized = "k=v,".repeat(130); // > 512 bytes
    for bad_tracestate in [
        "",
        "   ",
        "rojo=1\r\nX-Evil: 1",
        "rojo=1\nbar=2",
        &oversized,
    ] {
        assert!(
            matches!(
                TraceHeaders::from_parts(valid_tp, Some(bad_tracestate)),
                Err(Error::InvalidInput)
            ),
            "TraceHeaders::with_tracestate deve rejeitar tracestate inválido: {bad_tracestate:?}"
        );
    }
}

async fn http_capturing_headers(
    bytes: Vec<u8>,
    status: &str,
) -> (
    Url,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let status = status.to_owned();
    let captured = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let captured_bg = std::sync::Arc::clone(&captured);
    let handle = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            match socket.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= 16384 {
                        break;
                    }
                }
            }
        }
        let raw_request = String::from_utf8_lossy(&buf).into_owned();
        captured_bg.lock().unwrap().push(raw_request);
        let header = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            bytes.len()
        );
        let _ = socket.write_all(header.as_bytes()).await;
        let _ = socket.write_all(&bytes).await;
    });
    (base, captured, handle)
}

fn extract_header_value(raw_request: &str, header_name: &str) -> Option<String> {
    raw_request
        .split("\r\n\r\n")
        .next()
        .unwrap_or(raw_request)
        .lines()
        .skip(1)
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.trim().eq_ignore_ascii_case(header_name) {
                Some(value.trim().to_string())
            } else {
                None
            }
        })
}

#[tokio::test]
async fn fetch_and_fetch_block_propagate_w3c_traceparent_header_across_hedged_requests() {
    use opentelemetry::trace::TracerProvider as _;
    use opentelemetry_sdk::propagation::TraceContextPropagator;
    use opentelemetry_sdk::trace::SdkTracerProvider;
    use std::collections::HashMap;
    use tracing::instrument::WithSubscriber;
    use tracing::Instrument;
    use tracing_subscriber::layer::SubscriberExt;

    opentelemetry::global::set_text_map_propagator(TraceContextPropagator::new());
    let provider = SdkTracerProvider::builder().build();
    let subscriber = tracing_subscriber::registry()
        .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("arkhe-p2p-w3c-test")));

    let expected_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let expected_traceparent_prefix = format!("00-{expected_trace_id}-");
    let expected_tracestate = "arkhe=p2p-blossom-test";
    let mut incoming = HashMap::new();
    incoming.insert(
        "traceparent".to_string(),
        format!("00-{expected_trace_id}-00f067aa0ba902b7-01"),
    );
    incoming.insert("tracestate".to_string(), expected_tracestate.to_string());

    let bytes = b"w3c-traced-blossom-payload";
    let digests = expected(bytes);

    let (fetch_origin, fetch_requests, fetch_handle) =
        http_capturing_headers(bytes.to_vec(), "200 OK").await;
    let (primary_fail_origin, primary_requests, primary_handle) =
        http_capturing_headers(b"upstream failure".to_vec(), "500 Internal Server Error").await;
    let (secondary_ok_origin, secondary_requests, secondary_handle) =
        http_capturing_headers(bytes.to_vec(), "200 OK").await;

    let fetch_transport = BlossomTransport::new(vec![fetch_origin.clone()], POLICY).unwrap();
    let fetch_candidate = candidate(
        fetch_origin.join(&hex::encode(digests.sha256)).unwrap(),
        digests,
    );
    let block_transport =
        BlossomTransport::new(vec![primary_fail_origin, secondary_ok_origin], POLICY).unwrap();

    async {
        let span = tracing::info_span!("arkhe_p2p.w3c_trace_propagation");
        arkhe_telemetry::restore_parent(&span, &incoming);

        async {
            let fetched_blob = fetch_transport
                .fetch(&fetch_candidate, digests, limits(1024))
                .await
                .expect("fetch deve suceder contra origem local");
            assert_eq!(fetched_blob.bytes(), bytes);

            let fetched_block = block_transport
                .fetch_block(digests.sha256, limits(1024))
                .await
                .expect("fetch_block deve suceder com failover para a segunda origem");
            assert_eq!(fetched_block, bytes);
        }
        .instrument(span)
        .await;
    }
    .with_subscriber(subscriber)
    .await;

    fetch_handle.await.unwrap();
    primary_handle.await.unwrap();
    secondary_handle.await.unwrap();

    for (label, requests) in [
        ("fetch", fetch_requests),
        ("fetch_block(primary)", primary_requests),
        ("fetch_block(failover)", secondary_requests),
    ] {
        let captured = requests.lock().unwrap();
        assert_eq!(
            captured.len(),
            1,
            "{label} deve emitir exatamente 1 requisição HTTP"
        );
        let traceparent = extract_header_value(&captured[0], "traceparent").unwrap_or_else(|| {
            panic!(
                "{label} não propagou o cabeçalho W3C traceparent:\n{}",
                captured[0]
            )
        });
        assert!(
            traceparent.starts_with(&expected_traceparent_prefix),
            "{label} propagou traceparent com trace_id divergente: {traceparent}"
        );
        assert_eq!(
            extract_header_value(&captured[0], "tracestate").as_deref(),
            Some(expected_tracestate),
            "{label} propagou tracestate divergente"
        );
    }

    let _ = provider.shutdown();
}
