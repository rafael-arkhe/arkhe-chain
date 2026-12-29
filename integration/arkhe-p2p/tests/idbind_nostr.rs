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
async fn nostr_discovery_blocks_ssrf_and_dns_rebinding_before_tcp_connect() {
    use arkhe_p2p::{discovery::NostrDiscovery, EndpointPolicy};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use std::time::Duration;
    use tokio::net::TcpListener;
    use url::Url;

    let listener = TcpListener::bind("[::1]:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let resolved: Vec<_> = tokio::net::lookup_host(("ip6-localhost", port))
        .await
        .expect("ip6-localhost deve resolver em ambiente Linux de teste")
        .collect();
    assert!(
        resolved.iter().any(|addr| addr.ip().is_loopback()),
        "ip6-localhost deve resolver para endereço loopback"
    );

    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    let server = tokio::spawn(async move {
        while let Ok((_socket, _)) = listener.accept().await {
            hits_bg.fetch_add(1, Ordering::SeqCst);
        }
    });

    // Hostname `ip6-localhost` passa pela validação sintática de `EndpointPolicy::default()`,
    // mas resolve via DNS para `::1`; `connect_validated_tcp` deve bloquear antes da conexão TCP.
    let relay = Url::parse(&format!("wss://ip6-localhost:{port}/")).unwrap();
    let discovery = NostrDiscovery::new(
        vec![relay],
        EndpointPolicy::default(),
        Duration::from_millis(500),
        8,
        4,
    )
    .expect("URL wss://ip6-localhost deve ser aceita na validação sintática");

    let observation = discovery.lookup([0xab; 32]).await;
    assert!(observation.candidates.is_empty());
    assert!(observation.relay_eose.is_empty());
    assert!(
        !observation.diagnostics.is_empty(),
        "bloqueio anti-SSRF deve registrar diagnóstico de relay incompleto"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "NostrDiscovery não deve abrir conexão TCP quando o DNS resolve para IP loopback bloqueado"
    );
    server.abort();
}

#[tokio::test]
async fn nostr_discovery_rejects_duplicate_json_keys_f01_and_accepts_clean_event() {
    use arkhe_p2p::{discovery::NostrDiscovery, EndpointPolicy};
    use futures_util::{SinkExt, StreamExt};
    use nostr::{EventBuilder, Keys, Kind, Tag};
    use sha2::{Digest, Sha256};
    use std::time::Duration;
    use tokio::net::TcpListener;
    use tokio_tungstenite::{accept_async, tungstenite::Message};
    use url::Url;

    async fn spawn_raw_relay(raw_frames: Vec<String>) -> Url {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let Ok(mut ws) = accept_async(stream).await else {
                return;
            };
            let _ = ws.next().await;
            for frame in raw_frames {
                let _ = ws.send(Message::Text(frame.into())).await;
            }
            let _ = ws
                .send(Message::Text(
                    json!(["EOSE", "arkhe-lookup"]).to_string().into(),
                ))
                .await;
        });
        Url::parse(&format!("ws://{addr}/")).unwrap()
    }

    let payload_hash: [u8; 32] = Sha256::digest(b"arkhe-f01-payload").into();
    let hash_hex = hex::encode(payload_hash);
    let candidate_url = format!("https://cdn.example/{hash_hex}");
    let keys = Keys::generate();
    let event = EventBuilder::new(Kind::Custom(1063), "")
        .tags([
            Tag::parse(["url", candidate_url.as_str()]).unwrap(),
            Tag::parse(["x", hash_hex.as_str()]).unwrap(),
            Tag::parse(["m", "application/octet-stream"]).unwrap(),
        ])
        .sign_with_keys(&keys)
        .unwrap();

    let clean_event_json = serde_json::to_string(&event).unwrap();
    // Injeta chave duplicada `"content"` antes da chave `"content":""` assinada.
    // Sem rejeição F0.1, `serde_json::from_str::<Value>` aplica last-key-wins e aceita o evento.
    let duplicate_event_json = clean_event_json.replacen(
        "\"content\":\"\"",
        "\"content\":\"smuggled\",\"content\":\"\"",
        1,
    );
    assert_ne!(
        clean_event_json, duplicate_event_json,
        "injeção da chave duplicada deve alterar o JSON do evento"
    );

    let duplicate_frame = format!("[\"EVENT\",\"arkhe-lookup\",{duplicate_event_json}]");
    let duplicate_relay = spawn_raw_relay(vec![duplicate_frame]).await;
    let loopback_policy = EndpointPolicy {
        allow_cleartext_loopback: true,
    };

    let obs_dup = NostrDiscovery::new(
        vec![duplicate_relay],
        loopback_policy,
        Duration::from_secs(2),
        8,
        4,
    )
    .unwrap()
    .lookup(payload_hash)
    .await;
    assert!(
        obs_dup.candidates.is_empty(),
        "frame Nostr com chave JSON duplicada (F0.1) deve ser rejeitado fail-closed"
    );
    assert_eq!(obs_dup.rejected_events, 1);
    assert_eq!(obs_dup.relay_eose.len(), 1);

    let clean_frame = format!("[\"EVENT\",\"arkhe-lookup\",{clean_event_json}]");
    let clean_relay = spawn_raw_relay(vec![clean_frame]).await;
    let obs_clean = NostrDiscovery::new(
        vec![clean_relay],
        loopback_policy,
        Duration::from_secs(2),
        8,
        4,
    )
    .unwrap()
    .lookup(payload_hash)
    .await;
    assert_eq!(
        obs_clean.candidates.len(),
        1,
        "evento Nostr válido sem chaves duplicadas deve ser aceito"
    );
    assert_eq!(obs_clean.rejected_events, 0);
    assert_eq!(obs_clean.relay_eose.len(), 1);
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
