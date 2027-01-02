use crate::{EndpointPolicy, Error};
use futures_util::{future::join_all, SinkExt, StreamExt};
use nostr::Event;
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{json, Value};
use std::{
    collections::HashSet,
    fmt,
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio_tungstenite::{
    client_async_tls_with_config,
    tungstenite::{protocol::WebSocketConfig, Message},
};
use url::Url;

/// Guardião F0.1 que percorre o documento JSON inteiro rejeitando chaves duplicadas
/// em qualquer nível de aninhamento antes da materialização de `serde_json::Value`.
struct DuplicateKeyGuard<'a>(&'a mut Option<String>);

impl<'de> DeserializeSeed<'de> for DuplicateKeyGuard<'_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for DuplicateKeyGuard<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("qualquer valor JSON válido sem chaves duplicadas")
    }

    fn visit_bool<E>(self, _v: bool) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i64<E>(self, _v: i64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u64<E>(self, _v: u64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_f64<E>(self, _v: f64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_str<E>(self, _v: &str) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_bytes<E>(self, _v: &[u8]) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        while seq.next_element_seed(DuplicateKeyGuard(self.0))?.is_some() {}
        Ok(())
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut seen = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                *self.0 = Some(key);
                return Err(de::Error::custom("chave JSON duplicada"));
            }
            map.next_value_seed(DuplicateKeyGuard(self.0))?;
        }
        Ok(())
    }
}

/// Valida todos os `SocketAddr` retornados pela resolução DNS de um relay Nostr
/// contra a política de egresso anti-SSRF (fail-closed se vazio ou qualquer IP bloqueado).
pub fn validate_resolved_relay_addrs(
    addrs: Vec<SocketAddr>,
    policy: EndpointPolicy,
) -> Result<Vec<SocketAddr>, Error> {
    if addrs.is_empty() {
        return Err(Error::InvalidInput);
    }
    for addr in &addrs {
        if arkhe_core::egress::validate_outbound_ip(addr.ip(), policy.allow_cleartext_loopback)
            .is_err()
        {
            return Err(Error::InvalidInput);
        }
    }
    Ok(addrs)
}

/// Resolve o host de um relay Nostr via DNS explícito e valida todos os endereços
/// resultantes antes da conexão TCP/TLS (mitigação anti-SSRF e anti-DNS-rebinding).
pub async fn resolve_and_validate_relay_addrs(
    relay: &Url,
    policy: EndpointPolicy,
) -> Result<Vec<SocketAddr>, Error> {
    if !policy.allows(relay, true) {
        return Err(Error::InvalidInput);
    }
    let host = relay.host_str().ok_or(Error::InvalidInput)?;
    let port = relay.port_or_known_default().ok_or(Error::InvalidInput)?;
    let ip_candidate = host.trim_start_matches('[').trim_end_matches(']');
    let resolved: Vec<SocketAddr> = if let Ok(ip) = ip_candidate.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        tokio::net::lookup_host((host, port))
            .await
            .map_err(Error::Io)?
            .collect()
    };
    validate_resolved_relay_addrs(resolved, policy)
}

/// Faz o parsing de um frame JSON recebido de relay Nostr em modo estrito F0.1,
/// rejeitando chaves JSON duplicadas em qualquer nível antes da conversão para `nostr::Event`.
pub fn parse_strict_relay_json(raw: &str) -> Result<Value, Error> {
    let mut duplicate_key = None;
    let mut deserializer = serde_json::Deserializer::from_str(raw);
    let scan = DuplicateKeyGuard(&mut duplicate_key).deserialize(&mut deserializer);
    if duplicate_key.is_some() || scan.is_err() || deserializer.end().is_err() {
        return Err(Error::InvalidInput);
    }
    serde_json::from_str::<Value>(raw).map_err(|_| Error::InvalidInput)
}

#[derive(Clone, Debug)]
pub struct Candidate {
    pub url: Url,
    pub sha256: [u8; 32],
    /// Claimed MIME type and publisher are metadata, not content authority.
    pub mime: Option<String>,
    pub publisher: Option<String>,
}

#[derive(Debug, Default)]
pub struct DiscoveryObservation {
    pub candidates: Vec<Candidate>,
    /// EOSE only describes this relay's response, never global completeness.
    pub relay_eose: Vec<String>,
    pub diagnostics: Vec<String>,
    pub rejected_events: usize,
}

#[derive(Default)]
struct RelayResult {
    candidates: Vec<Candidate>,
    eose: Option<String>,
    diagnostics: Vec<String>,
    rejected_events: usize,
}

pub struct NostrDiscovery {
    relays: Vec<Url>,
    policy: EndpointPolicy,
    deadline: Duration,
    max_events_per_relay: usize,
    max_candidates: usize,
    trusted_publishers: Option<HashSet<String>>,
}

impl NostrDiscovery {
    pub fn new(
        relays: Vec<Url>,
        policy: EndpointPolicy,
        deadline: Duration,
        max_events: usize,
        max_candidates: usize,
    ) -> Result<Self, Error> {
        if relays.is_empty()
            || relays.len() > 8
            || deadline.is_zero()
            || max_events == 0
            || max_events > 256
            || max_candidates == 0
            || max_candidates > 32
            || relays.iter().any(|u| !policy.allows(u, true))
        {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            relays,
            policy,
            deadline,
            max_events_per_relay: max_events,
            max_candidates,
            trusted_publishers: None,
        })
    }

    /// Restricts discovery to signed events emitted by the given lowercase hex pubkeys
    /// (fail-closed: rejects empty or malformed publisher sets).
    pub fn with_trusted_publishers(
        mut self,
        publishers: impl IntoIterator<Item = String>,
    ) -> Result<Self, Error> {
        let mut set = HashSet::new();
        for pk in publishers {
            let normalized = pk.to_ascii_lowercase();
            if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(Error::InvalidInput);
            }
            set.insert(normalized);
        }
        if set.is_empty() {
            return Err(Error::InvalidInput);
        }
        self.trusted_publishers = Some(set);
        Ok(self)
    }

    /// Queries all configured relays concurrently with isolated per-relay event and candidate
    /// budgets so one malicious relay cannot eclipse honest relays.
    /// Caller supplies the expected SHA-256; a discovered BLAKE3 is never trusted.
    pub async fn lookup(&self, sha256: [u8; 32]) -> DiscoveryObservation {
        let per_relay_candidates = self.max_candidates;
        let futures = self
            .relays
            .iter()
            .map(|relay| self.query_relay(relay, sha256, per_relay_candidates));
        let results = join_all(futures).await;

        let mut observation = DiscoveryObservation::default();
        let mut per_relay_queues: Vec<std::collections::VecDeque<Candidate>> =
            Vec::with_capacity(results.len());

        for res in results {
            observation.rejected_events += res.rejected_events;
            if let Some(eose) = res.eose {
                observation.relay_eose.push(eose);
            }
            observation.diagnostics.extend(res.diagnostics);
            per_relay_queues.push(res.candidates.into());
        }

        // Fair round-robin merge across relays so no single relay can monopolize candidate slots.
        let mut seen = HashSet::new();
        loop {
            let mut progressed = false;
            for queue in &mut per_relay_queues {
                if observation.candidates.len() >= self.max_candidates {
                    break;
                }
                while let Some(candidate) = queue.pop_front() {
                    if seen.insert(candidate.url.to_string()) {
                        observation.candidates.push(candidate);
                        progressed = true;
                        break;
                    }
                }
            }
            if !progressed || observation.candidates.len() >= self.max_candidates {
                break;
            }
        }

        observation
    }

    async fn query_relay(
        &self,
        relay: &Url,
        sha256: [u8; 32],
        per_relay_candidates: usize,
    ) -> RelayResult {
        let mut result = RelayResult::default();
        let mut seen_local = HashSet::new();
        let mut frames = 0usize;

        let query = async {
            let config = WebSocketConfig::default()
                .max_message_size(Some(64 * 1024))
                .max_frame_size(Some(64 * 1024));
            let host = relay.host_str().ok_or(())?;
            let port = relay.port_or_known_default().ok_or(())?;
            let tcp_stream = arkhe_core::egress::connect_validated_tcp(
                host,
                port,
                self.policy.allow_cleartext_loopback,
            )
            .await
            .map_err(|_| ())?;
            let (mut socket, _) =
                client_async_tls_with_config(relay.as_str(), tcp_stream, Some(config), None)
                    .await
                    .map_err(|_| ())?;
            socket
                .send(Message::Text(
                    json!([
                        "REQ",
                        "arkhe-lookup",
                        {
                            "kinds": [1063],
                            "#x": [hex::encode(sha256)],
                            "limit": self.max_events_per_relay
                        }
                    ])
                    .to_string()
                    .into(),
                ))
                .await
                .map_err(|_| ())?;
            while let Some(message) = socket.next().await {
                frames += 1;
                if frames > self.max_events_per_relay {
                    result.diagnostics.push(format!(
                        "relay event budget exhausted: {}",
                        relay.origin().ascii_serialization()
                    ));
                    return Err(());
                }
                let message = message.map_err(|_| ())?;
                let Message::Text(text) = message else {
                    continue;
                };
                let Ok(value) = parse_strict_relay_json(&text) else {
                    result.rejected_events += 1;
                    continue;
                };
                if value[0] == "EOSE" && value[1] == "arkhe-lookup" {
                    result.eose = Some(relay.to_string());
                    return Ok(());
                }
                if value[0] != "EVENT" || value[1] != "arkhe-lookup" {
                    continue;
                }
                let candidate = serde_json::from_value::<Event>(value[2].clone())
                    .ok()
                    .and_then(|event| self.candidate(&event, sha256));
                if let Some(candidate) = candidate {
                    if seen_local.insert(candidate.url.to_string()) {
                        result.candidates.push(candidate);
                    }
                    if result.candidates.len() >= per_relay_candidates {
                        result.diagnostics.push(format!(
                            "relay candidate budget exhausted: {}",
                            relay.origin().ascii_serialization()
                        ));
                        return Err(());
                    }
                } else {
                    result.rejected_events += 1;
                }
            }
            Err(())
        };

        if !matches!(tokio::time::timeout(self.deadline, query).await, Ok(Ok(()))) {
            result.diagnostics.push(format!(
                "relay incomplete: {}",
                relay.origin().ascii_serialization()
            ));
        }

        result
    }

    fn candidate(&self, event: &Event, expected: [u8; 32]) -> Option<Candidate> {
        if event.kind.as_u16() != 1063 || event.verify().is_err() {
            return None;
        }
        let pubkey_hex = event.pubkey.to_hex().to_ascii_lowercase();
        if let Some(trusted) = &self.trusted_publishers {
            if !trusted.contains(&pubkey_hex) {
                return None;
            }
        }
        let tag = |name: &str| -> Option<String> {
            let mut tags = event
                .tags
                .iter()
                .filter(|t| t.as_slice().first().is_some_and(|s| s == name));
            let first = tags.next()?.as_slice();
            if first.len() != 2 || tags.next().is_some() {
                return None;
            }
            Some(first[1].clone())
        };
        if tag("x")? != hex::encode(expected) {
            return None;
        }
        let url = Url::parse(&tag("url")?).ok()?;
        if !self.policy.allows(&url, false) {
            return None;
        }
        let mime = tag("m")?;
        if mime.len() > 128
            || !mime.is_ascii()
            || mime != mime.to_ascii_lowercase()
            || !mime.contains('/')
        {
            return None;
        }
        Some(Candidate {
            url,
            sha256: expected,
            mime: Some(mime),
            publisher: Some(pubkey_hex),
        })
    }
}
