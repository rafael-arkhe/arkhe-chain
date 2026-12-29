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
