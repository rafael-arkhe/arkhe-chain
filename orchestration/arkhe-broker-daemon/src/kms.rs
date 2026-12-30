//! KMS/HSM receipt signing custody for `arkhe-broker-daemon`.
//!
//! In production mode, broker receipt signing keys remain non-exportable inside
//! an external KMS or HSM. Every returned Ed25519 signature is verified against
//! the pinned public key before being emitted in a [`crate::daemon::SignedBrokerReceipt`].

use arkhe_runtime::portable_wer::{
    build_hardened_http_client, read_http_body_bounded, validate_service_url,
    MAX_HTTP_RESPONSE_BYTES,
};
use async_trait::async_trait;
use ed25519_dalek::{Signature, VerifyingKey};
#[cfg(any(test, feature = "test-utils"))]
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use thiserror::Error;

/// Abstract Ed25519 receipt signing interface for the isolated broker daemon.
#[async_trait]
pub trait BrokerReceiptSigner: Send + Sync {
    fn key_id(&self) -> Option<&str>;
    fn public_key(&self) -> [u8; 32];
    async fn sign(&self, payload: &[u8]) -> Result<[u8; 64], String>;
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
#[async_trait]
impl BrokerReceiptSigner for InMemoryBrokerSigner {
    fn key_id(&self) -> Option<&str> {
        self.key_id.as_deref()
    }

    fn public_key(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    async fn sign(&self, payload: &[u8]) -> Result<[u8; 64], String> {
        Ok(self.signing_key.sign(payload).to_bytes())
    }
}

/// Low-level transport backend for KMS/HSM signing providers (Vault Transit, AWS/GCP KMS, PKCS#11).
#[async_trait]
pub trait KmsSigningBackend: Send + Sync {
    async fn sign_payload(&self, key_id: &str, payload: &[u8]) -> Result<[u8; 64], String>;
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

#[async_trait]
impl BrokerReceiptSigner for KmsHsmSigner {
    fn key_id(&self) -> Option<&str> {
        Some(&self.key_id)
    }

    fn public_key(&self) -> [u8; 32] {
        self.public_key
    }

    async fn sign(&self, payload: &[u8]) -> Result<[u8; 64], String> {
        let raw = self.backend.sign_payload(&self.key_id, payload).await?;
        let key = VerifyingKey::from_bytes(&self.public_key).map_err(|e| e.to_string())?;
        let sig = Signature::from_bytes(&raw);
        key.verify_strict(payload, &sig).map_err(|_| {
            "FAIL_CLOSED: KMS backend returned invalid signature for pinned key".to_owned()
        })?;
        Ok(raw)
    }
}

/// HTTP KMS/HSM signing backend. Never stores raw key material locally.
pub struct HttpKmsBackend {
    endpoint_url: String,
    bearer_token_env: Option<String>,
    client: reqwest::Client,
}

impl HttpKmsBackend {
    pub fn new(
        endpoint_url: impl Into<String>,
        bearer_token_env: Option<String>,
    ) -> Result<Self, String> {
        let endpoint_url = endpoint_url.into();
        validate_service_url(&endpoint_url).map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        let client = build_hardened_http_client(Some(Duration::from_secs(15)), "KMS")
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        Ok(Self {
            endpoint_url,
            bearer_token_env,
            client,
        })
    }
}

#[derive(Deserialize)]
struct HttpKmsSignResponse {
    signature_hex: String,
}

#[async_trait]
impl KmsSigningBackend for HttpKmsBackend {
    async fn sign_payload(&self, key_id: &str, payload: &[u8]) -> Result<[u8; 64], String> {
        let token = match &self.bearer_token_env {
            Some(var) if !var.trim().is_empty() => Some(
                std::env::var(var)
                    .map_err(|_| format!("FAIL_CLOSED: missing KMS auth token env var {var}"))?,
            ),
            _ => None,
        };
        let body = json!({
            "key_id": key_id,
            "payload_hex": hex::encode(payload),
        });
        let mut req = self.client.post(&self.endpoint_url).json(&body);
        if let Some(tok) = token {
            req = req.bearer_auth(tok);
        }
        req = arkhe_telemetry::apply_w3c_trace_headers(
            req,
            |_, _| false,
            |req, name, value| req.header(name, value),
        );
        let resp = req
            .send()
            .await
            .map_err(|e| format!("KMS request failed: {e}"))?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(format!(
                "FAIL_CLOSED: KMS endpoint redirect HTTP {} rejected (fail-closed)",
                status.as_u16()
            ));
        }
        if !status.is_success() {
            return Err(format!("KMS endpoint returned HTTP {status}"));
        }
        let resp_bytes = read_http_body_bounded(resp, MAX_HTTP_RESPONSE_BYTES, "KMS")
            .await
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        let parsed: HttpKmsSignResponse = serde_json::from_slice(&resp_bytes)
            .map_err(|e| format!("invalid KMS response: {e}"))?;
        let bytes = hex::decode(&parsed.signature_hex)
            .map_err(|e| format!("invalid KMS signature hex: {e}"))?;
        bytes
            .try_into()
            .map_err(|_| "KMS signature must be 64 bytes".to_owned())
    }
}

/// TTL máximo permitido (em segundos) para tokens efêmeros JIT emitidos pelo broker.
pub const MAX_EPHEMERAL_TOKEN_TTL_SECS: u64 = 300;

const EPHEMERAL_TOKEN_SIGNING_DOMAIN: &[u8] = b"AKG:BROKER:EPHEMERAL_TOKEN:v1\0";

/// Escopo restritivo vinculado a um token efêmero JIT emitido para um workload de agente.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenScope {
    /// Identificador canônico do workload autorizado.
    pub workload_id: String,
    /// Lista explícita de ferramentas permitidas (sem curingas e sem entradas vazias).
    pub tool_allowlist: Vec<String>,
    /// Escopo de ação autorizado para execução.
    pub action_scope: String,
}

impl TokenScope {
    /// Valida as invariantes fail-closed do escopo antes de emitir ou aceitar um token.
    pub fn validate(&self) -> Result<(), EphemeralTokenError> {
        if self.workload_id.trim().is_empty() {
            return Err(EphemeralTokenError::InvalidScope(
                "workload_id não pode ser vazio".into(),
            ));
        }
        if self.action_scope.trim().is_empty() {
            return Err(EphemeralTokenError::InvalidScope(
                "action_scope não pode ser vazio".into(),
            ));
        }
        if self.tool_allowlist.is_empty() {
            return Err(EphemeralTokenError::InvalidScope(
                "tool_allowlist não pode ser vazia".into(),
            ));
        }
        for tool in &self.tool_allowlist {
            if tool.trim().is_empty() || tool.contains('*') {
                return Err(EphemeralTokenError::InvalidScope(format!(
                    "entrada inválida na tool_allowlist: '{tool}'"
                )));
            }
        }
        Ok(())
    }
}

/// Token efêmero JIT assinado via Ed25519/KMS com TTL <= 300s e nonce de uso único.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralAgentToken {
    /// Escopo vinculado ao token (`workload_id`, `tool_allowlist`, `action_scope`).
    pub scope: TokenScope,
    /// Nonce criptográfico de uso único para proteção anti-replay.
    pub nonce: String,
    /// Timestamp UNIX (segundos) de emissão.
    pub issued_at_unix: i64,
    /// Timestamp UNIX (segundos) de expiração.
    pub expires_at_unix: i64,
    /// Identificador opcional da chave KMS/HSM utilizada na assinatura.
    pub key_id: Option<String>,
    /// Chave pública Ed25519 (32 bytes em hex) que emitiu o token.
    pub broker_public_key_hex: String,
    /// Assinatura Ed25519 (64 bytes em hex) sobre os bytes canônicos do token.
    pub signature_hex: String,
}

impl EphemeralAgentToken {
    /// Serialização canônica com separação de domínio usada para assinar e verificar o token.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut v = serde_json::to_value(self).expect("serializable ephemeral token");
        v.as_object_mut().unwrap().remove("signature_hex");
        let mut bytes = EPHEMERAL_TOKEN_SIGNING_DOMAIN.to_vec();
        bytes.extend(serde_json::to_vec(&v).expect("canonical json"));
        bytes
    }
}

/// Erros fail-closed de emissão e verificação de tokens efêmeros JIT.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EphemeralTokenError {
    #[error("FAIL_CLOSED: escopo de token inválido: {0}")]
    InvalidScope(String),
    #[error("FAIL_CLOSED: TTL inválido ({requested_secs}s); permitido 1..={max_secs}s")]
    InvalidTtl { requested_secs: u64, max_secs: u64 },
    #[error("FAIL_CLOSED: janela temporal inválida (issued_at={issued_at_unix}, expires_at={expires_at_unix})")]
    InvalidTimestamps {
        issued_at_unix: i64,
        expires_at_unix: i64,
    },
    #[error("FAIL_CLOSED: token efêmero expirado (now={now_unix}, expires_at={expires_at_unix})")]
    Expired { now_unix: i64, expires_at_unix: i64 },
    #[error(
        "FAIL_CLOSED: token efêmero ainda não válido (now={now_unix}, issued_at={issued_at_unix})"
    )]
    NotYetValid { now_unix: i64, issued_at_unix: i64 },
    #[error("FAIL_CLOSED: workload_id divergente (esperado={expected}, recebido={actual})")]
    WorkloadMismatch { expected: String, actual: String },
    #[error("FAIL_CLOSED: ferramenta fora da tool_allowlist: {tool}")]
    ToolOutOfScope { tool: String },
    #[error("FAIL_CLOSED: action_scope divergente (esperado={expected}, recebido={actual})")]
    ActionOutOfScope { expected: String, actual: String },
    #[error("FAIL_CLOSED: replay detectado para nonce {nonce}")]
    ReplayedNonce { nonce: String },
    #[error("FAIL_CLOSED: assinatura Ed25519/KMS inválida: {0}")]
    InvalidSignature(String),
    #[error("FAIL_CLOSED: falha ao assinar token efêmero via KMS: {0}")]
    SigningFailed(String),
    #[error("FAIL_CLOSED: armazenamento anti-replay corrompido (mutex poisoned)")]
    NonceStorePoisoned,
}

/// Contrato de emissão e verificação de tokens efêmeros JIT com escopo e anti-replay.
#[async_trait]
pub trait EphemeralTokenBroker: Send + Sync {
    /// Emite um token efêmero JIT assinado com TTL limitado a `1..=300` segundos.
    async fn issue_token(
        &self,
        scope: TokenScope,
        ttl_secs: u64,
        now_unix: i64,
    ) -> Result<EphemeralAgentToken, EphemeralTokenError>;

    /// Verifica assinatura Ed25519/KMS, janela temporal, escopo e consome o nonce (uso único).
    async fn verify_and_consume(
        &self,
        token: &EphemeralAgentToken,
        expected_workload_id: &str,
        requested_tool: &str,
        requested_action_scope: &str,
        now_unix: i64,
    ) -> Result<(), EphemeralTokenError>;
}

/// Broker de tokens efêmeros JIT respaldado por um [`BrokerReceiptSigner`] (KMS/HSM ou teste).
pub struct KmsEphemeralTokenBroker {
    signer: Arc<dyn BrokerReceiptSigner>,
    consumed_nonces: Mutex<HashMap<String, i64>>,
}

impl KmsEphemeralTokenBroker {
    /// Cria um novo broker de tokens efêmeros vinculado ao assinador KMS/Ed25519 informado.
    pub fn new(signer: Arc<dyn BrokerReceiptSigner>) -> Self {
        Self {
            signer,
            consumed_nonces: Mutex::new(HashMap::new()),
        }
    }
}

#[async_trait]
impl EphemeralTokenBroker for KmsEphemeralTokenBroker {
    async fn issue_token(
        &self,
        scope: TokenScope,
        ttl_secs: u64,
        now_unix: i64,
    ) -> Result<EphemeralAgentToken, EphemeralTokenError> {
        scope.validate()?;
        if ttl_secs == 0 || ttl_secs > MAX_EPHEMERAL_TOKEN_TTL_SECS {
            return Err(EphemeralTokenError::InvalidTtl {
                requested_secs: ttl_secs,
                max_secs: MAX_EPHEMERAL_TOKEN_TTL_SECS,
            });
        }
        let expires_at_unix = now_unix.checked_add(ttl_secs as i64).ok_or(
            EphemeralTokenError::InvalidTimestamps {
                issued_at_unix: now_unix,
                expires_at_unix: i64::MAX,
            },
        )?;

        let mut token = EphemeralAgentToken {
            scope,
            // uuidv4-allow: security-token (nonce criptográfico de token efêmero de agente)
            nonce: uuid::Uuid::new_v4().to_string(),
            issued_at_unix: now_unix,
            expires_at_unix,
            key_id: self.signer.key_id().map(str::to_owned),
            broker_public_key_hex: hex::encode(self.signer.public_key()),
            signature_hex: String::new(),
        };

        let bytes = token.signing_bytes();
        let sig = self
            .signer
            .sign(&bytes)
            .await
            .map_err(EphemeralTokenError::SigningFailed)?;
        token.signature_hex = hex::encode(sig);
        Ok(token)
    }

    async fn verify_and_consume(
        &self,
        token: &EphemeralAgentToken,
        expected_workload_id: &str,
        requested_tool: &str,
        requested_action_scope: &str,
        now_unix: i64,
    ) -> Result<(), EphemeralTokenError> {
        token.scope.validate()?;
        if token.nonce.trim().is_empty() {
            return Err(EphemeralTokenError::InvalidSignature(
                "nonce vazio no token efêmero".into(),
            ));
        }

        let ttl = token
            .expires_at_unix
            .checked_sub(token.issued_at_unix)
            .ok_or(EphemeralTokenError::InvalidTimestamps {
                issued_at_unix: token.issued_at_unix,
                expires_at_unix: token.expires_at_unix,
            })?;
        if ttl <= 0 || ttl > MAX_EPHEMERAL_TOKEN_TTL_SECS as i64 {
            return Err(EphemeralTokenError::InvalidTimestamps {
                issued_at_unix: token.issued_at_unix,
                expires_at_unix: token.expires_at_unix,
            });
        }

        if token.key_id.as_deref() != self.signer.key_id() {
            return Err(EphemeralTokenError::InvalidSignature(
                "key_id divergente da chave KMS configurada".into(),
            ));
        }

        let expected_pk = self.signer.public_key();
        if token.broker_public_key_hex != hex::encode(expected_pk) {
            return Err(EphemeralTokenError::InvalidSignature(
                "chave pública divergente da chave KMS configurada".into(),
            ));
        }

        let sig_vec = hex::decode(token.signature_hex.trim()).map_err(|e| {
            EphemeralTokenError::InvalidSignature(format!("assinatura hex inválida: {e}"))
        })?;
        let sig_bytes: [u8; 64] = sig_vec.try_into().map_err(|_| {
            EphemeralTokenError::InvalidSignature("assinatura Ed25519 deve ter 64 bytes".into())
        })?;
        let vk = VerifyingKey::from_bytes(&expected_pk).map_err(|_| {
            EphemeralTokenError::InvalidSignature("chave pública Ed25519 inválida".into())
        })?;
        if vk.is_weak() {
            return Err(EphemeralTokenError::InvalidSignature(
                "chave pública Ed25519 fraca".into(),
            ));
        }
        let sig = Signature::from_bytes(&sig_bytes);
        vk.verify_strict(&token.signing_bytes(), &sig)
            .map_err(|_| {
                EphemeralTokenError::InvalidSignature("verificação Ed25519 estrita falhou".into())
            })?;

        if now_unix >= token.expires_at_unix {
            return Err(EphemeralTokenError::Expired {
                now_unix,
                expires_at_unix: token.expires_at_unix,
            });
        }
        if now_unix < token.issued_at_unix {
            return Err(EphemeralTokenError::NotYetValid {
                now_unix,
                issued_at_unix: token.issued_at_unix,
            });
        }

        if token.scope.workload_id != expected_workload_id {
            return Err(EphemeralTokenError::WorkloadMismatch {
                expected: expected_workload_id.to_owned(),
                actual: token.scope.workload_id.clone(),
            });
        }
        if token.scope.action_scope != requested_action_scope {
            return Err(EphemeralTokenError::ActionOutOfScope {
                expected: requested_action_scope.to_owned(),
                actual: token.scope.action_scope.clone(),
            });
        }
        if !token
            .scope
            .tool_allowlist
            .iter()
            .any(|t| t == requested_tool)
        {
            return Err(EphemeralTokenError::ToolOutOfScope {
                tool: requested_tool.to_owned(),
            });
        }

        let mut nonces = self
            .consumed_nonces
            .lock()
            .map_err(|_| EphemeralTokenError::NonceStorePoisoned)?;
        nonces.retain(|_, &mut exp| exp > now_unix);
        if nonces.contains_key(&token.nonce) {
            return Err(EphemeralTokenError::ReplayedNonce {
                nonce: token.nonce.clone(),
            });
        }
        nonces.insert(token.nonce.clone(), token.expires_at_unix);
        Ok(())
    }
}
