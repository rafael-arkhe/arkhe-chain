use crate::{
    discovery::Candidate,
    verify::{DualVerifier, ExpectedDigests, VerifiedBlob},
    EndpointPolicy, Error, Limits,
};
use futures_util::TryStreamExt;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::task::JoinSet;
use tokio_util::io::StreamReader;
use url::Url;

const DEFAULT_BLOSSOM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_BLOSSOM_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Debug)]
struct OriginHealth {
    successes: u64,
    failures: u64,
    consecutive_failures: u32,
    ema_latency_ms: f64,
}

impl Default for OriginHealth {
    fn default() -> Self {
        Self {
            successes: 0,
            failures: 0,
            consecutive_failures: 0,
            ema_latency_ms: 50.0,
        }
    }
}

impl OriginHealth {
    fn score(&self) -> f64 {
        let base = 100.0 + (self.successes.min(50) as f64) * 2.0;
        let fail_penalty = (self.failures.min(50) as f64) * 15.0
            + (self.consecutive_failures.min(10) as f64) * 40.0;
        let latency_penalty = (self.ema_latency_ms / 25.0).min(40.0);
        base - fail_penalty - latency_penalty
    }

    fn record_success(&mut self, elapsed: Duration) {
        self.successes = self.successes.saturating_add(1);
        self.consecutive_failures = 0;
        let ms = elapsed.as_secs_f64() * 1000.0;
        self.ema_latency_ms = self.ema_latency_ms * 0.7 + ms * 0.3;
    }

    fn record_failure(&mut self) {
        self.failures = self.failures.saturating_add(1);
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
    }
}

fn build_traced_get(
    client: &reqwest::Client,
    url: Url,
    w3c_headers: &[(&'static str, String)],
) -> reqwest::RequestBuilder {
    let mut req = client.get(url);
    for (name, value) in w3c_headers {
        req = req.header(*name, value.as_str());
    }
    req
}

pub struct BlossomTransport {
    client: reqwest::Client,
    origins: Vec<Url>,
    policy: EndpointPolicy,
    health: Arc<Mutex<HashMap<String, OriginHealth>>>,
}

#[derive(Debug, thiserror::Error)]
#[error("acquisition incomplete after {attempts} candidate(s)")]
pub struct Incomplete {
    pub attempts: usize,
}

impl BlossomTransport {
    /// One overall budget across fallbacks; no global NotFound assertion.
    pub async fn acquire(
        &self,
        candidates: &[Candidate],
        expected: ExpectedDigests,
        limits: Limits,
    ) -> Result<VerifiedBlob, Incomplete> {
        let mut attempts = 0;
        let operation = async {
            for candidate in candidates.iter().take(32) {
                attempts += 1;
                if let Ok(blob) = self.fetch(candidate, expected, limits).await {
                    return Ok(blob);
                }
            }
            Err(())
        };
        match tokio::time::timeout(limits.deadline, operation).await {
            Ok(Ok(blob)) => Ok(blob),
            _ => Err(Incomplete { attempts }),
        }
    }

    pub fn new(origins: Vec<Url>, policy: EndpointPolicy) -> Result<Self, Error> {
        if origins.is_empty()
            || origins.len() > 16
            || origins
                .iter()
                .any(|u| !policy.allows(u, false) || u.path() != "/" || u.query().is_some())
        {
            return Err(Error::InvalidInput);
        }
        let client = arkhe_core::egress::build_hardened_http_client(
            DEFAULT_BLOSSOM_REQUEST_TIMEOUT,
            DEFAULT_BLOSSOM_CONNECT_TIMEOUT,
            policy.allow_cleartext_loopback,
        )?;
        let mut health_map = HashMap::with_capacity(origins.len());
        for origin in &origins {
            health_map.insert(origin.to_string(), OriginHealth::default());
        }
        Ok(Self {
            client,
            origins,
            policy,
            health: Arc::new(Mutex::new(health_map)),
        })
    }

    /// Returns the current adaptive health score for `origin`.
    pub fn origin_health_score(&self, origin: &Url) -> Option<f64> {
        self.health
            .lock()
            .ok()
            .and_then(|map| map.get(origin.as_str()).map(OriginHealth::score))
    }

    fn ranked_origins(&self) -> Vec<Url> {
        let mut scored: Vec<(usize, f64, Url)> = {
            let guard = self.health.lock().ok();
            self.origins
                .iter()
                .enumerate()
                .map(|(idx, origin)| {
                    let score = guard
                        .as_ref()
                        .and_then(|map| map.get(origin.as_str()))
                        .map_or(100.0, OriginHealth::score);
                    (idx, score, origin.clone())
                })
                .collect()
        };
        scored.sort_by(|a, b| {
            b.1.partial_cmp(&a.1)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.0.cmp(&b.0))
        });
        scored.into_iter().map(|(_, _, u)| u).collect()
    }

    async fn fetch_block_from_origin(
        client: reqwest::Client,
        origin: Url,
        hash: [u8; 32],
        max_bytes: usize,
        health: Arc<Mutex<HashMap<String, OriginHealth>>>,
        w3c_headers: Arc<Vec<(&'static str, String)>>,
    ) -> Result<Vec<u8>, Error> {
        let started = Instant::now();
        let origin_key = origin.to_string();
        let url = origin
            .join(&hex::encode(hash))
            .map_err(|_| Error::InvalidInput)?;
        let outcome = async {
            let mut response = build_traced_get(&client, url, &w3c_headers).send().await?;
            if response.status() != reqwest::StatusCode::OK {
                return Err(Error::HttpStatus(response.status().as_u16()));
            }
            let mut bytes = Vec::new();
            while let Some(chunk) = response.chunk().await? {
                if chunk.len() > max_bytes.saturating_sub(bytes.len()) {
                    return Err(Error::TooLarge);
                }
                bytes.extend_from_slice(&chunk);
            }
            if <[u8; 32]>::from(<sha2::Sha256 as sha2::Digest>::digest(&bytes)) != hash {
                return Err(Error::Sha256Mismatch);
            }
            Ok(bytes)
        }
        .await;

        if let Ok(mut map) = health.lock() {
            let entry = map.entry(origin_key).or_default();
            if outcome.is_ok() {
                entry.record_success(started.elapsed());
            } else {
                entry.record_failure();
            }
        }
        outcome
    }

    /// One Hashtree block, accepted only if SHA-256 of the stored bytes equals
    /// `hash`. Runs hedged multi-origin failover across health-ranked origins.
    pub async fn fetch_block(&self, hash: [u8; 32], limits: Limits) -> Result<Vec<u8>, Error> {
        let limits = limits.validate()?;
        let ranked = self.ranked_origins();
        let hedge_delay = (limits.deadline / 4)
            .max(Duration::from_millis(20))
            .min(Duration::from_millis(200));
        let w3c_headers = Arc::new(arkhe_telemetry::current_w3c_headers());

        tokio::time::timeout(limits.deadline, async {
            let mut in_flight: JoinSet<Result<Vec<u8>, Error>> = JoinSet::new();
            let mut next_idx = 0usize;
            let mut last_err: Option<Error> = None;

            // Launch primary healthiest origin immediately.
            if let Some(origin) = ranked.get(next_idx) {
                next_idx += 1;
                in_flight.spawn(Self::fetch_block_from_origin(
                    self.client.clone(),
                    origin.clone(),
                    hash,
                    limits.max_bytes,
                    Arc::clone(&self.health),
                    Arc::clone(&w3c_headers),
                ));
            }

            loop {
                if next_idx < ranked.len() {
                    match tokio::time::timeout(hedge_delay, in_flight.join_next()).await {
                        Ok(Some(Ok(Ok(bytes)))) => {
                            in_flight.abort_all();
                            return Ok(bytes);
                        }
                        Ok(Some(Ok(Err(err)))) => {
                            last_err = Some(err);
                            // Immediately fail over to next healthiest origin.
                            let origin = ranked[next_idx].clone();
                            next_idx += 1;
                            in_flight.spawn(Self::fetch_block_from_origin(
                                self.client.clone(),
                                origin,
                                hash,
                                limits.max_bytes,
                                Arc::clone(&self.health),
                                Arc::clone(&w3c_headers),
                            ));
                        }
                        Ok(Some(Err(_))) => {
                            let origin = ranked[next_idx].clone();
                            next_idx += 1;
                            in_flight.spawn(Self::fetch_block_from_origin(
                                self.client.clone(),
                                origin,
                                hash,
                                limits.max_bytes,
                                Arc::clone(&self.health),
                                Arc::clone(&w3c_headers),
                            ));
                        }
                        Ok(None) | Err(_) => {
                            // Hedge delay elapsed without answer: launch next healthiest origin concurrently.
                            let origin = ranked[next_idx].clone();
                            next_idx += 1;
                            in_flight.spawn(Self::fetch_block_from_origin(
                                self.client.clone(),
                                origin,
                                hash,
                                limits.max_bytes,
                                Arc::clone(&self.health),
                                Arc::clone(&w3c_headers),
                            ));
                        }
                    }
                } else {
                    match in_flight.join_next().await {
                        Some(Ok(Ok(bytes))) => {
                            in_flight.abort_all();
                            return Ok(bytes);
                        }
                        Some(Ok(Err(err))) => {
                            last_err = Some(err);
                        }
                        Some(Err(_)) => {}
                        None => return Err(last_err.unwrap_or(Error::Timeout)),
                    }
                }
            }
        })
        .await
        .map_err(|_| Error::Timeout)?
    }

    pub async fn fetch(
        &self,
        candidate: &Candidate,
        expected: ExpectedDigests,
        limits: Limits,
    ) -> Result<VerifiedBlob, Error> {
        let limits = limits.validate()?;
        let url = &candidate.url;
        let path = format!("/{}", hex::encode(expected.sha256));
        let suffix = url.path().strip_prefix(&path).ok_or(Error::InvalidInput)?;
        if candidate.sha256 != expected.sha256
            || !self.policy.allows(url, false)
            || url.query().is_some()
            || !self
                .origins
                .iter()
                .any(|base| base.origin() == url.origin())
            || !(suffix.is_empty()
                || suffix
                    .strip_prefix('.')
                    .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric())))
        {
            return Err(Error::InvalidInput);
        }
        let w3c_headers = arkhe_telemetry::current_w3c_headers();
        tokio::time::timeout(limits.deadline, async {
            let response = build_traced_get(&self.client, url.clone(), &w3c_headers)
                .send()
                .await?;
            if response.status() != reqwest::StatusCode::OK {
                return Err(Error::HttpStatus(response.status().as_u16()));
            }
            if response
                .content_length()
                .is_some_and(|n| n > limits.max_bytes as u64)
            {
                return Err(Error::TooLarge);
            }
            let stream = response.bytes_stream().map_err(std::io::Error::other);
            DualVerifier::new(expected, limits)?
                .verify(StreamReader::new(stream))
                .await
        })
        .await
        .map_err(|_| Error::Timeout)?
    }
}
