//! KMS/HSM receipt signing custody for `arkhe-broker-daemon`.
//!
//! In production mode, broker receipt signing keys remain non-exportable inside
//! an external KMS or HSM. Every returned Ed25519 signature is verified against
//! the pinned public key before being emitted in a [`crate::daemon::SignedBrokerReceipt`].

use ed25519_dalek::{Signature, VerifyingKey};
#[cfg(any(test, feature = "test-utils"))]
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Condvar, Mutex},
    time::Duration,
};

/// Abstract Ed25519 receipt signing interface for the isolated broker daemon.
pub trait BrokerReceiptSigner: Send + Sync {
    fn key_id(&self) -> Option<&str>;
    fn public_key(&self) -> [u8; 32];
    fn sign(&self, payload: &[u8]) -> Result<[u8; 64], String>;
}

/// In-memory Ed25519 signer for unit tests only.
#[cfg(any(test, feature = "test-utils"))]
pub struct InMemoryBrokerSigner {
    key_id: Option<String>,
    signing_key: SigningKey,
}

#[cfg(any(test, feature = "test-utils"))]
impl InMemoryBrokerSigner {
    pub fn new(signing_key: SigningKey) -> Self {
        Self {
            key_id: None,
            signing_key,
        }
    }

    pub fn with_key_id(key_id: impl Into<String>, signing_key: SigningKey) -> Self {
        Self {
            key_id: Some(key_id.into()),
            signing_key,
        }
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl BrokerReceiptSigner for InMemoryBrokerSigner {
    fn key_id(&self) -> Option<&str> {
        self.key_id.as_deref()
    }

    fn public_key(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    fn sign(&self, payload: &[u8]) -> Result<[u8; 64], String> {
        Ok(self.signing_key.sign(payload).to_bytes())
    }
}

/// Low-level transport backend for KMS/HSM signing providers (Vault Transit, AWS/GCP KMS, PKCS#11).
pub trait KmsSigningBackend: Send + Sync {
    fn sign_payload(&self, key_id: &str, payload: &[u8]) -> Result<[u8; 64], String>;
}

/// Declarative KMS/HSM signer handle configuration in `BrokerDaemonConfig`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KmsSignerConfig {
    /// External KMS/HSM signing endpoint (`https://...` or loopback `http://` for local tests).
    pub endpoint_url: String,
    /// Non-exportable key handle identifier inside the KMS/HSM.
    pub key_id: String,
    /// Pinned 32-byte Ed25519 public key (64 hex chars).
    pub public_key_hex: String,
    /// Optional environment variable holding the bearer token for the KMS endpoint.
    #[serde(default)]
    pub bearer_token_env: Option<String>,
}

impl KmsSignerConfig {
    /// Build a verified [`KmsHsmSigner`] from this configuration. Fails closed on
    /// empty key_id, weak/malformed public key, or non-HTTPS/non-loopback endpoint.
    pub fn build_signer(&self) -> Result<Arc<dyn BrokerReceiptSigner>, String> {
        let pk_bytes = hex::decode(self.public_key_hex.trim())
            .map_err(|e| format!("FAIL_CLOSED: invalid kms public_key_hex: {e}"))?;
        let pk: [u8; 32] = pk_bytes.try_into().map_err(|_| {
            "FAIL_CLOSED: kms public_key_hex must be 32 bytes (64 hex chars)".to_owned()
        })?;
        let backend = Arc::new(HttpKmsBackend::new(
            self.endpoint_url.clone(),
            self.bearer_token_env.clone(),
        )?);
        let signer = KmsHsmSigner::new(self.key_id.clone(), pk, backend)?;
        Ok(Arc::new(signer))
    }
}

/// Production KMS/HSM signer that delegates Ed25519 signing to an external backend
/// and verifies every returned signature against its pinned public key before returning.
pub struct KmsHsmSigner {
    key_id: String,
    public_key: [u8; 32],
    backend: Arc<dyn KmsSigningBackend>,
}

impl KmsHsmSigner {
    pub fn new(
        key_id: impl Into<String>,
        public_key: [u8; 32],
        backend: Arc<dyn KmsSigningBackend>,
    ) -> Result<Self, String> {
        let key_id = key_id.into();
        if key_id.trim().is_empty() {
            return Err("FAIL_CLOSED: KMS key_id must not be empty".into());
        }
        let verifying = VerifyingKey::from_bytes(&public_key)
            .map_err(|_| "FAIL_CLOSED: invalid KMS public key".to_owned())?;
        if verifying.is_weak() {
            return Err("FAIL_CLOSED: weak KMS public key".into());
        }
        Ok(Self {
            key_id,
            public_key,
            backend,
        })
    }
}

impl BrokerReceiptSigner for KmsHsmSigner {
    fn key_id(&self) -> Option<&str> {
        Some(&self.key_id)
    }

    fn public_key(&self) -> [u8; 32] {
        self.public_key
    }

    fn sign(&self, payload: &[u8]) -> Result<[u8; 64], String> {
        let raw = self.backend.sign_payload(&self.key_id, payload)?;
        let key = VerifyingKey::from_bytes(&self.public_key).map_err(|e| e.to_string())?;
        let sig = Signature::from_bytes(&raw);
        key.verify_strict(payload, &sig).map_err(|_| {
            "FAIL_CLOSED: KMS backend returned invalid signature for pinned key".to_owned()
        })?;
        Ok(raw)
    }
}

fn validate_kms_url(endpoint: &str) -> Result<(), String> {
    let trimmed = endpoint.trim();
    if trimmed.starts_with("https://")
        || trimmed.starts_with("http://127.0.0.1:")
        || trimmed.starts_with("http://127.0.0.1/")
        || trimmed.starts_with("http://localhost:")
        || trimmed.starts_with("http://localhost/")
        || trimmed.starts_with("http://[::1]:")
        || trimmed.starts_with("http://[::1]/")
    {
        return Ok(());
    }
    Err("FAIL_CLOSED: external KMS/HSM endpoint must use https:// or loopback http://".into())
}

const KMS_HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP_DRIVER_MAX_IN_FLIGHT: usize = 64;

type BoxHttpFuture = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

struct InFlightLimiter {
    in_flight: Mutex<usize>,
    available: Condvar,
    limit: usize,
}

impl InFlightLimiter {
    fn new(limit: usize) -> Self {
        Self {
            in_flight: Mutex::new(0),
            available: Condvar::new(),
            limit,
        }
    }

    fn acquire(self: &Arc<Self>) -> InFlightPermit {
        let mut count = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
        while *count >= self.limit {
            count = self
                .available
                .wait(count)
                .unwrap_or_else(|e| e.into_inner());
        }
        *count += 1;
        InFlightPermit {
            limiter: Arc::clone(self),
        }
    }
}

struct InFlightPermit {
    limiter: Arc<InFlightLimiter>,
}

impl Drop for InFlightPermit {
    fn drop(&mut self) {
        let mut count = self
            .limiter
            .in_flight
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *count = count.saturating_sub(1);
        self.limiter.available.notify_one();
    }
}

/// Dedicated single-threaded HTTP driver executing pooled `reqwest::Client`
/// futures over a bounded channel without invoking `block_in_place`.
struct SyncHttpDriver {
    tx: Option<tokio::sync::mpsc::Sender<BoxHttpFuture>>,
    limiter: Arc<InFlightLimiter>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl SyncHttpDriver {
    fn new(thread_name: &'static str) -> Result<Self, String> {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<BoxHttpFuture>(HTTP_DRIVER_MAX_IN_FLIGHT);
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);
        let thread = std::thread::Builder::new()
            .name(thread_name.to_owned())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => {
                        let _ = ready_tx.send(Ok(()));
                        rt
                    }
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!(
                            "failed to initialize KMS HTTP driver runtime: {e}"
                        )));
                        return;
                    }
                };
                rt.block_on(async move {
                    while let Some(fut) = rx.recv().await {
                        tokio::spawn(fut);
                    }
                });
            })
            .map_err(|e| format!("failed to spawn KMS HTTP driver thread: {e}"))?;

        ready_rx
            .recv()
            .map_err(|_| "KMS HTTP driver thread exited during startup".to_owned())??;

        Ok(Self {
            tx: Some(tx),
            limiter: Arc::new(InFlightLimiter::new(HTTP_DRIVER_MAX_IN_FLIGHT)),
            thread: Some(thread),
        })
    }

    fn execute<F, T>(&self, future: F) -> Result<T, String>
    where
        F: Future<Output = Result<T, String>> + Send + 'static,
        T: Send + 'static,
    {
        let permit = self.limiter.acquire();
        let (resp_tx, resp_rx) = std::sync::mpsc::sync_channel(1);
        let task: BoxHttpFuture = Box::pin(async move {
            let _permit = permit;
            let res = future.await;
            let _ = resp_tx.send(res);
        });
        let tx = self
            .tx
            .as_ref()
            .ok_or_else(|| "KMS HTTP driver has shut down".to_owned())?;
        tx.try_send(task)
            .map_err(|_| "KMS HTTP driver channel closed".to_owned())?;
        resp_rx
            .recv()
            .map_err(|_| "KMS HTTP driver dropped response before completion".to_owned())?
    }
}

impl Drop for SyncHttpDriver {
    fn drop(&mut self) {
        self.tx.take();
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

/// HTTP KMS/HSM signing backend. Never stores raw key material locally.
pub struct HttpKmsBackend {
    endpoint_url: String,
    bearer_token_env: Option<String>,
    client: reqwest::Client,
    driver: SyncHttpDriver,
}

impl HttpKmsBackend {
    pub fn new(
        endpoint_url: impl Into<String>,
        bearer_token_env: Option<String>,
    ) -> Result<Self, String> {
        let endpoint_url = endpoint_url.into();
        validate_kms_url(&endpoint_url)?;
        let client = reqwest::Client::builder()
            .timeout(KMS_HTTP_TIMEOUT)
            .build()
            .map_err(|e| e.to_string())?;
        let driver = SyncHttpDriver::new("arkhe-broker-kms-http")?;
        Ok(Self {
            endpoint_url,
            bearer_token_env,
            client,
            driver,
        })
    }
}

#[derive(Deserialize)]
struct HttpKmsSignResponse {
    signature_hex: String,
}

impl KmsSigningBackend for HttpKmsBackend {
    fn sign_payload(&self, key_id: &str, payload: &[u8]) -> Result<[u8; 64], String> {
        let url = self.endpoint_url.clone();
        let token = match &self.bearer_token_env {
            Some(var) if !var.trim().is_empty() => Some(
                std::env::var(var)
                    .map_err(|_| format!("FAIL_CLOSED: missing KMS auth token env var {var}"))?,
            ),
            _ => None,
        };
        let client = self.client.clone();
        let body = json!({
            "key_id": key_id,
            "payload_hex": hex::encode(payload),
        });
        self.driver.execute(async move {
            let mut req = client.post(&url).json(&body);
            if let Some(tok) = token {
                req = req.bearer_auth(tok);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| format!("KMS request failed: {e}"))?;
            if !resp.status().is_success() {
                return Err(format!("KMS endpoint returned HTTP {}", resp.status()));
            }
            let parsed: HttpKmsSignResponse = resp
                .json()
                .await
                .map_err(|e| format!("invalid KMS response: {e}"))?;
            let bytes = hex::decode(&parsed.signature_hex)
                .map_err(|e| format!("invalid KMS signature hex: {e}"))?;
            bytes
                .try_into()
                .map_err(|_| "KMS signature must be 64 bytes".to_owned())
        })
    }
}
