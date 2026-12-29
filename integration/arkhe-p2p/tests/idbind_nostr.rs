//! Cross-implementation check for AKG-IDBIND v1: the Nostr proof produced by
//! `arkhe-wormgraph::binding` (own NIP-01 serializer + k256 BIP-340) must be a
//! valid event for the independent `nostr` crate, and the event id must match
//! the stdlib Python reference.
use serde_json::{json, Value};

fn read(name: &str) -> Value {
    let path = format!("{}/../../tests/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn binding_event_verifies_with_the_nostr_crate() {
    let signed = read("identity_binding_signed.json");
    let reference = read("identity_binding_vectors.json");
    let proof = &signed["signed"][0]["external_proof"]["nostr"];
    let id = reference["vectors"][0]["nostr"]["event_id_hex"].clone();
    let event = json!({
        "id": id,
        "pubkey": signed["nostr_pubkey_hex"],
        "created_at": proof["created_at"],
        "kind": 30078,
        "tags": proof["tags"],
        "content": proof["content"],
        "sig": proof["sig"],
    });
    let parsed: nostr::Event = serde_json::from_value(event.clone()).unwrap();
    parsed
        .verify()
        .expect("nostr crate accepts the binding event");

    let mut tampered = event;
    tampered["content"] = json!("changed");
    let parsed: nostr::Event = serde_json::from_value(tampered).unwrap();
    assert!(parsed.verify().is_err());
}

#[tokio::test]
async fn nostr_discovery_rejects_dns_resolved_private_or_loopback_ip_when_disallowed() {
    use arkhe_p2p::{
        discovery::{resolve_and_validate_relay_addrs, validate_resolved_relay_addrs},
        EndpointPolicy, Error,
    };
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use url::Url;

    let strict_policy = EndpointPolicy {
        allow_cleartext_loopback: false,
    };

    for blocked_ip in [
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6(Ipv4Addr::new(127, 0, 0, 1).to_ipv6_mapped()),
    ] {
        let res =
            validate_resolved_relay_addrs(vec![SocketAddr::new(blocked_ip, 443)], strict_policy);
        assert!(
            matches!(res, Err(Error::InvalidInput)),
            "resolved IP {blocked_ip} must be rejected when allow_cleartext_loopback is false, got {res:?}"
        );
    }

    // Fail-closed: mixed public + private/metadata DNS response must be rejected completely.
    let mixed = vec![
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 443),
    ];
    assert!(matches!(
        validate_resolved_relay_addrs(mixed, strict_policy),
        Err(Error::InvalidInput)
    ));

    // Fail-closed: empty DNS response must be rejected.
    assert!(matches!(
        validate_resolved_relay_addrs(Vec::new(), strict_policy),
        Err(Error::InvalidInput)
    ));

    // Public IP is allowed under strict policy.
    let public = vec![SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        443,
    )];
    assert_eq!(
        validate_resolved_relay_addrs(public.clone(), strict_policy).unwrap(),
        public
    );

    // Hostname resolving to loopback via system resolver is rejected under strict policy.
    let localhost_relay = Url::parse("wss://localhost:443").unwrap();
    assert!(matches!(
        resolve_and_validate_relay_addrs(&localhost_relay, strict_policy).await,
        Err(Error::InvalidInput)
    ));

    // Private/metadata IPs remain rejected even when loopback is explicitly allowed.
    let loopback_policy = EndpointPolicy {
        allow_cleartext_loopback: true,
    };
    assert!(matches!(
        validate_resolved_relay_addrs(
            vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
                80,
            )],
            loopback_policy,
        ),
        Err(Error::InvalidInput)
    ));
    assert!(matches!(
        validate_resolved_relay_addrs(
            vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 80)],
            loopback_policy,
        ),
        Err(Error::InvalidInput)
    ));
}

#[tokio::test]
async fn nostr_discovery_rejects_duplicate_json_keys_in_relay_event() {
    use arkhe_p2p::{discovery::NostrDiscovery, EndpointPolicy};
    use futures_util::{SinkExt, StreamExt};
    use nostr::{EventBuilder, Keys, Kind, Tag};
    use sha2::{Digest, Sha256};
    use std::time::Duration;
    use tokio::net::TcpListener;
    use tokio_tungstenite::{accept_async, tungstenite::Message};
    use url::Url;

    let sha256: [u8; 32] = Sha256::digest(b"f01-duplicate-key-test").into();
    let sha256_hex = hex::encode(sha256);
    let keys = Keys::generate();
    let event = EventBuilder::new(Kind::Custom(1063), "")
        .tags([
            Tag::parse(["url", "http://127.0.0.1:31001/blob"]).unwrap(),
            Tag::parse(["x", &sha256_hex]).unwrap(),
            Tag::parse(["m", "application/octet-stream"]).unwrap(),
        ])
        .sign_with_keys(&keys)
        .unwrap();

    // Inject a duplicate "pubkey" key ahead of the real "pubkey" so last-key-wins parsers
    // would silently accept and verify the event, while F0.1 strict parsing must reject it.
    let event_json = serde_json::to_string(&event).unwrap();
    let decoy_pubkey = "0".repeat(64);
    let needle = format!("\"pubkey\":\"{}\"", event.pubkey.to_hex());
    assert!(
        event_json.contains(&needle),
        "serialized event must contain pubkey field"
    );
    let duplicate_event_json = event_json.replacen(
        &needle,
        &format!("\"pubkey\":\"{decoy_pubkey}\",{needle}"),
        1,
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            if let Ok(mut ws) = accept_async(stream).await {
                if let Some(Ok(Message::Text(req))) = ws.next().await {
                    let parsed: Value = serde_json::from_str(&req).unwrap();
                    let sub_id = parsed[1].as_str().unwrap_or("arkhe-lookup");
                    let frame = format!("[\"EVENT\",\"{sub_id}\",{duplicate_event_json}]");
                    let _ = ws.send(Message::Text(frame.into())).await;
                    let eose = json!(["EOSE", sub_id]).to_string();
                    let _ = ws.send(Message::Text(eose.into())).await;
                }
            }
        }
    });

    let relay_url = Url::parse(&format!("ws://{addr}")).unwrap();
    let discovery = NostrDiscovery::new(
        vec![relay_url],
        EndpointPolicy {
            allow_cleartext_loopback: true,
        },
        Duration::from_secs(2),
        8,
        4,
    )
    .unwrap();

    let obs = discovery.lookup(sha256).await;
    assert!(
        obs.candidates.is_empty(),
        "event with duplicate JSON keys must never be promoted to Candidate, got {:?}",
        obs.candidates
    );
    assert_eq!(
        obs.rejected_events, 1,
        "event with duplicate JSON keys must be counted in rejected_events"
    );
}
