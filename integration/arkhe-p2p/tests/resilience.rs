use arkhe_p2p::{
    discovery::NostrDiscovery, transport::BlossomTransport, EndpointPolicy, Error, Limits,
};
use futures_util::{SinkExt, StreamExt};
use nostr::{EventBuilder, Keys, Kind, Tag};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tokio_tungstenite::{accept_async, tungstenite::Message};
use url::Url;

fn signed_blossom_event(keys: &Keys, sha256_hex: &str, url: &str) -> nostr::Event {
    EventBuilder::new(Kind::Custom(1063), "")
        .tags([
            Tag::parse(["url", url]).unwrap(),
            Tag::parse(["x", sha256_hex]).unwrap(),
            Tag::parse(["m", "application/octet-stream"]).unwrap(),
        ])
        .sign_with_keys(keys)
        .unwrap()
}

async fn spawn_mock_relay(events: Vec<nostr::Event>, delay: Duration) -> Url {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            if let Ok(mut ws) = accept_async(stream).await {
                if let Some(Ok(Message::Text(req))) = ws.next().await {
                    let parsed: Value = serde_json::from_str(&req).unwrap();
                    let sub_id = parsed[1].as_str().unwrap_or("sub").to_string();
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    for ev in &events {
                        let frame = json!(["EVENT", sub_id, ev]).to_string();
                        if ws.send(Message::Text(frame.into())).await.is_err() {
                            return;
                        }
                    }
                    let eose = json!(["EOSE", sub_id]).to_string();
                    let _ = ws.send(Message::Text(eose.into())).await;
                }
            }
        }
    });
    Url::parse(&format!("ws://{addr}")).unwrap()
}

async fn spawn_http_origin(status: &'static str, body: Vec<u8>) -> Url {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let body = body.clone();
            tokio::spawn(async move {
                let mut req_buf = [0u8; 1024];
                let _ = stream.read(&mut req_buf).await;
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(&body).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    Url::parse(&format!("http://{addr}/")).unwrap()
}

#[tokio::test]
async fn concurrent_relay_budgets_prevent_malicious_flood_eclipse() {
    let sha256: [u8; 32] = Sha256::digest(b"honest-content").into();
    let sha256_hex = hex::encode(sha256);

    let attacker_keys = Keys::generate();
    let honest_keys = Keys::generate();

    // Malicious relay floods 20 events pointing to attacker mirrors.
    let flood_events: Vec<_> = (0..20)
        .map(|i| {
            signed_blossom_event(
                &attacker_keys,
                &sha256_hex,
                &format!("http://127.0.0.1:19{i:02}/evil-{i}"),
            )
        })
        .collect();
    let honest_url = "http://127.0.0.1:28888/honest-blob";
    let honest_events = vec![signed_blossom_event(&honest_keys, &sha256_hex, honest_url)];

    let malicious_relay = spawn_mock_relay(flood_events, Duration::ZERO).await;
    let honest_relay = spawn_mock_relay(honest_events, Duration::from_millis(25)).await;

    let discovery = NostrDiscovery::new(
        vec![malicious_relay, honest_relay],
        EndpointPolicy {
            allow_cleartext_loopback: true,
        },
        Duration::from_secs(2),
        8,
        4,
    )
    .unwrap();

    let obs = discovery.lookup(sha256).await;
    assert_eq!(obs.candidates.len(), 4);
    assert!(
        obs.candidates.iter().any(|c| c.url.as_str() == honest_url),
        "honest relay candidate must not be eclipsed by flooding relay"
    );
}

#[tokio::test]
async fn trusted_publisher_allowlist_filters_untrusted_events() {
    let sha256: [u8; 32] = Sha256::digest(b"trusted-content").into();
    let sha256_hex = hex::encode(sha256);

    let untrusted_keys = Keys::generate();
    let trusted_keys = Keys::generate();
    let trusted_pub = trusted_keys.public_key().to_hex();

    let relay = spawn_mock_relay(
        vec![
            signed_blossom_event(&untrusted_keys, &sha256_hex, "http://127.0.0.1:30001/evil"),
            signed_blossom_event(&trusted_keys, &sha256_hex, "http://127.0.0.1:30002/good"),
        ],
        Duration::ZERO,
    )
    .await;

    // Empty allowlist fails closed.
    let empty_err = NostrDiscovery::new(
        vec![relay.clone()],
        EndpointPolicy {
            allow_cleartext_loopback: true,
        },
        Duration::from_secs(2),
        8,
        4,
    )
    .unwrap()
    .with_trusted_publishers(Vec::<String>::new());
    assert!(matches!(empty_err, Err(Error::InvalidInput)));

    let discovery = NostrDiscovery::new(
        vec![relay],
        EndpointPolicy {
            allow_cleartext_loopback: true,
        },
        Duration::from_secs(2),
        8,
        4,
    )
    .unwrap()
    .with_trusted_publishers([trusted_pub])
    .unwrap();

    let obs = discovery.lookup(sha256).await;
    assert_eq!(obs.candidates.len(), 1);
    assert_eq!(
        obs.candidates[0].url.as_str(),
        "http://127.0.0.1:30002/good"
    );
    assert_eq!(obs.rejected_events, 1);
}

#[tokio::test]
async fn blossom_transport_hedged_multi_origin_failover_and_health_scoring() {
    let payload = b"arkhe-verified-blossom-block".to_vec();
    let sha256: [u8; 32] = Sha256::digest(&payload).into();

    let failing_origin = spawn_http_origin("500 Internal Server Error", b"down".to_vec()).await;
    let healthy_origin = spawn_http_origin("200 OK", payload.clone()).await;

    let transport = BlossomTransport::new(
        vec![failing_origin.clone(), healthy_origin.clone()],
        EndpointPolicy {
            allow_cleartext_loopback: true,
        },
    )
    .unwrap();

    let limits = Limits {
        max_bytes: 1024,
        deadline: Duration::from_secs(2),
    };
    let fetched = transport.fetch_block(sha256, limits).await.unwrap();
    assert_eq!(fetched, payload);

    let failing_score = transport.origin_health_score(&failing_origin).unwrap();
    let healthy_score = transport.origin_health_score(&healthy_origin).unwrap();
    assert!(
        healthy_score > failing_score,
        "healthy origin score ({healthy_score}) should exceed failing origin score ({failing_score})"
    );
}
