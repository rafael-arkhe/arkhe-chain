//! SDK cliente compartilhado e contratos tipados para o `arkhe-runtime`.
//!
//! Centraliza os DTOs canônicos (`ProposedWork`, `WorkIntent`, `TelemetryInput`,
//! `SignedHostTelemetryBundle`, `CognitionHandoffRequest`,
//! `FederatedWorkRequest`, `AgiPipelineReceiptBundle`, `WorkExecutionResponse`),
//! autenticação delegada HMAC-SHA256 (`RuntimeCredentialProvider`) e o cliente
//! assíncrono `ArkheRuntimeClient` para `/v1/work`,
//! `/v1/cognition/handoff`, `/v1/federated/work`, `/v1/evidence/{digest}`,
//! `/v1/objects/{kind}/{digest}` e `/v1/acal/snapshot`.

#![deny(unsafe_code)]

pub mod agi_protocol;
pub mod http_egress;

pub use agi_protocol::{
    build_scoped_dispatch_envelope, compute_aos_intent_k_idem, verify_actor_binding,
    AgiProtocolDispatchEnvelope, AgiProtocolError, AgiProtocolRejectionCode, AgiProtocolVerifier,
    AosCausalityRecord, AosIdentityBindingRecord, AosIntentRecord, AosRiskTier, AuthTokenReference,
    CausalFrontierRef, CausalOrderBasis, EffectLedgerRef, GenerationFencingGuard,
    HybridLogicalClock, IdempotencyKeyDerivation, IdentityBindingScope, IdentityBindingScopeKind,
    IdentityLifecycleState, ImmutableCoreContractRefs, OutboxStatus, ProtocolIdentityClaim,
    ProtocolIdentityType, StatefulAgiProtocolVerifier, TraceCorrelation, TransactionalOutboxRecord,
    VerifiedAgiProtocolEnvelope, AOS_CAUSALITY_CONTRACT_ID, AOS_CAUSALITY_SCHEMA_VERSION,
    AOS_CORE_AUTH_CONTRACT_ID, AOS_CORE_EFFECT_CONTRACT_ID, AOS_CORE_RECOVERY_CONTRACT_ID,
    AOS_IDENTITY_BINDING_CONTRACT_ID, AOS_IDENTITY_BINDING_SCHEMA_VERSION, AOS_INTENT_CONTRACT_ID,
    AOS_INTENT_K_IDEM_DOMAIN_SEPARATOR, AOS_INTENT_SCHEMA_VERSION, USF_FREEZE_GATE_CODE,
};

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

pub use arkhe_core::{
    evidence::EvidenceEnvelope,
    review::{HumanReviewEvidence, ReviewDecision},
    work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
    worker::{ClassificationBinding, CognitiveOperation, WorkerExecutionRecord},
    Digest32,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::Utc;
use ed25519_dalek::{Signer, SigningKey};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use thiserror::Error;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

/// Timeout padrão aplicado às chamadas HTTP do `ArkheRuntimeClient`.
pub const DEFAULT_CLIENT_TIMEOUT: Duration = Duration::from_secs(15);

/// Teto padrão (em bytes) para leitura de corpo HTTP de respostas do `arkhe-runtime` (2 MiB).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Alias de compatibilidade para o limite máximo (em bytes) aceito ao ler corpos de resposta HTTP do `arkhe-runtime` (2 MiB).
pub const MAX_RUNTIME_RESPONSE_BYTES: usize = DEFAULT_MAX_RESPONSE_BYTES;

/// Política configurável de egress HTTP aplicada pelo `ArkheRuntimeClient` e por
/// `RuntimeCredentialProvider::TokenExchange`.
///
/// Redirecionamentos HTTP 3xx são sempre bloqueados (`reqwest::redirect::Policy::none()`)
/// e não podem ser habilitados por esta política.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeEgressPolicy {
    /// Permite `http://` exclusivamente para endereços estritos de loopback
    /// (`localhost`, `127.0.0.0/8` e `::1`). Quando `false`, exige `https://`.
    pub allow_loopback_http: bool,
    /// Limite máximo (em bytes) aceito ao ler o corpo de uma resposta HTTP.
    pub max_response_bytes: usize,
}

impl Default for RuntimeEgressPolicy {
    fn default() -> Self {
        Self {
            allow_loopback_http: true,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        }
    }
}

impl RuntimeEgressPolicy {
    /// Cria uma política estrita que exige `https://` inclusive para loopback.
    #[must_use]
    pub const fn https_only() -> Self {
        Self {
            allow_loopback_http: false,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        }
    }

    /// Define se `http://` em loopback estrito é permitido.
    #[must_use]
    pub const fn with_allow_loopback_http(mut self, allow_loopback_http: bool) -> Self {
        self.allow_loopback_http = allow_loopback_http;
        self
    }

    /// Define o teto máximo em bytes para leitura de respostas HTTP.
    #[must_use]
    pub const fn with_max_response_bytes(mut self, max_response_bytes: usize) -> Self {
        self.max_response_bytes = max_response_bytes;
        self
    }

    /// Valida os parâmetros internos da política em modo fail-closed.
    pub fn validate(&self) -> Result<(), RuntimeClientError> {
        if self.max_response_bytes == 0 {
            return Err(RuntimeClientError::EgressPolicyViolation(
                "max_response_bytes deve ser maior que zero".into(),
            ));
        }
        Ok(())
    }

    /// Valida e normaliza uma URL de egress HTTP/HTTPS em modo fail-closed.
    ///
    /// Rejeita URLs vazias, caracteres de controle, esquemas fora de `http`/`https`,
    /// credenciais embutidas (`user:pass@host`), hosts/IPs de metadata/link-local/multicast/não
    /// especificados e `http://` fora de loopback estrito (ou qualquer `http://` quando
    /// `allow_loopback_http == false`).
    pub fn validate_url(&self, raw_url: &str) -> Result<String, RuntimeClientError> {
        self.validate()?;
        let trimmed = raw_url.trim();
        if trimmed.is_empty() {
            return Err(RuntimeClientError::InvalidBaseUrl);
        }
        if trimmed.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0')) {
            return Err(RuntimeClientError::EgressPolicyViolation(
                "URL de egress contém caracteres de controle proibidos".into(),
            ));
        }
        let parsed = reqwest::Url::parse(trimmed).map_err(|err| {
            RuntimeClientError::EgressPolicyViolation(format!("URL de egress inválida: {err}"))
        })?;

        let scheme = parsed.scheme();
        if scheme != "http" && scheme != "https" {
            return Err(RuntimeClientError::EgressPolicyViolation(format!(
                "esquema de URL não permitido para egress HTTP: {scheme}"
            )));
        }

        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(RuntimeClientError::EgressPolicyViolation(
                "URL de egress não pode conter credenciais embutidas".into(),
            ));
        }

        let Some(raw_host) = parsed.host_str() else {
            return Err(RuntimeClientError::EgressPolicyViolation(
                "URL de egress sem host".into(),
            ));
        };
        let normalized_host = raw_host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if normalized_host.is_empty() {
            return Err(RuntimeClientError::EgressPolicyViolation(
                "URL de egress com host vazio".into(),
            ));
        }

        if arkhe_core::egress::is_metadata_hostname(&normalized_host) {
            return Err(RuntimeClientError::EgressPolicyViolation(format!(
                "host de metadata bloqueado pela política de egress: {normalized_host}"
            )));
        }

        let is_loopback = if let Ok(ip) = normalized_host.parse::<IpAddr>() {
            arkhe_core::egress::validate_outbound_ip(ip, true)
                .map_err(RuntimeClientError::EgressPolicyViolation)?;
            arkhe_core::egress::is_loopback_ip(ip)
        } else {
            normalized_host == "localhost"
        };

        if scheme == "http" {
            if !self.allow_loopback_http {
                return Err(RuntimeClientError::EgressPolicyViolation(
                    "HTTP em texto claro bloqueado (política HTTPS-only ativa)".into(),
                ));
            }
            if !is_loopback {
                return Err(RuntimeClientError::EgressPolicyViolation(format!(
                    "HTTP em texto claro permitido apenas para loopback estrito; host rejeitado: {normalized_host}"
                )));
            }
        }

        Ok(parsed.as_str().trim_end_matches('/').to_owned())
    }
}

fn is_loopback_endpoint(url: &str) -> bool {
    reqwest::Url::parse(url)
        .ok()
        .and_then(|parsed| parsed.host_str().map(str::to_owned))
        .is_some_and(|raw_host| {
            let normalized = raw_host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if normalized == "localhost" {
                return true;
            }
            normalized
                .parse::<IpAddr>()
                .is_ok_and(arkhe_core::egress::is_loopback_ip)
        })
}

/// Validade padrão (em segundos) para tokens delegados HMAC-SHA256.
pub const DEFAULT_DELEGATED_TOKEN_TTL_SECS: i64 = 60;

/// Teto máximo de validade (em segundos) aceito para tokens delegados HMAC-SHA256.
pub const MAX_DELEGATED_TOKEN_TTL_SECS: i64 = 300;

/// Tolerância máxima (em segundos) para `iat` no futuro por desvio de relógio.
pub const MAX_DELEGATED_TOKEN_CLOCK_SKEW_SECS: i64 = 30;

/// Alias de compatibilidade para a tolerância máxima de desvio futuro de `iat` (em segundos).
pub const MAX_DELEGATED_TOKEN_IAT_SKEW_SECS: i64 = MAX_DELEGATED_TOKEN_CLOCK_SKEW_SECS;

/// Audiência canônica exigida pelo `arkhe-runtime` nos tokens delegados.
pub const RUNTIME_TOKEN_AUDIENCE: &str = "arkhe-runtime";

/// Emissor padrão para tokens delegados emitidos via SDK.
pub const RUNTIME_DEFAULT_ISSUER: &str = "arkhe-runtime-client";

/// Escopo exigido para submissão de trabalho e handoff cognitivo.
pub const RUNTIME_SCOPE_WORK_SUBMIT: &str = "work:submit";

/// Escopo exigido para leitura de evidências, objetos canônicos e status.
pub const RUNTIME_SCOPE_EVIDENCE_READ: &str = "evidence:read";

/// Escopo padrão para chamadas ao `arkhe-runtime`.
pub const RUNTIME_DEFAULT_SCOPE: &str = "work:submit evidence:read";

/// Domínio canônico da assinatura Ed25519 do pacote de telemetria do host.
/// Sincronizado com `arkhe_kernel::host_telemetry::HOST_TELEMETRY_ATTESTATION_DOMAIN`.
pub const HOST_TELEMETRY_ATTESTATION_DOMAIN: &[u8] = b"AKG:HOST:TELEMETRY:ATTESTATION:v1\0";

/// Os cinco tipos CamelCase canônicos aceitos por `GET /v1/objects/{kind}/{digest}`.
pub const CANONICAL_OBJECT_KINDS: [&str; 5] = [
    "WorkIntent",
    "WorkerExecutionRecord",
    "CalibrationPrediction",
    "CalibrationOutcome",
    "CalibrationReport",
];

/// Valida uma URL de endpoint do `arkhe-runtime` ou de troca de tokens contra vetores de SSRF.
///
/// Regras fail-closed:
/// - Exige esquema `https://` ou loopback estrito (`http://127.0.0.1`, `http://localhost`, `http://[::1]`).
/// - Rejeita `userinfo` embutido (`user:pass@` ou `user@`).
/// - Rejeita hosts link-local e de metadados em nuvem (`169.254.0.0/16`, `fe80::/10`,
///   `::ffff:169.254.0.0/112`, `metadata.google.internal`, `metadata.goog`).
pub fn validate_runtime_url(raw: &str) -> Result<String, RuntimeClientError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(RuntimeClientError::InvalidBaseUrl);
    }
    let parsed = reqwest::Url::parse(trimmed).map_err(|_| RuntimeClientError::InvalidBaseUrl)?;
    if parsed.cannot_be_a_base() || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(RuntimeClientError::InvalidBaseUrl);
    }
    let host_raw = parsed
        .host_str()
        .ok_or(RuntimeClientError::InvalidBaseUrl)?;
    let host_unbracketed = host_raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_raw);

    let is_strict_loopback = if let Ok(ip) = host_unbracketed.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                if v4.is_link_local() {
                    return Err(RuntimeClientError::InvalidBaseUrl);
                }
                v4 == Ipv4Addr::LOCALHOST
            }
            IpAddr::V6(v6) => {
                let is_v6_link_local = (v6.segments()[0] & 0xffc0) == 0xfe80;
                let is_v4_mapped_link_local =
                    v6.to_ipv4_mapped().is_some_and(|v4| v4.is_link_local());
                if is_v6_link_local || is_v4_mapped_link_local {
                    return Err(RuntimeClientError::InvalidBaseUrl);
                }
                v6 == Ipv6Addr::LOCALHOST
            }
        }
    } else {
        let domain = host_unbracketed.trim_end_matches('.').to_ascii_lowercase();
        if domain.is_empty()
            || domain == "metadata.google.internal"
            || domain.ends_with(".metadata.google.internal")
            || domain == "metadata.goog"
        {
            return Err(RuntimeClientError::InvalidBaseUrl);
        }
        domain == "localhost"
    };

    match parsed.scheme() {
        "https" => Ok(trimmed.to_owned()),
        "http" if is_strict_loopback => Ok(trimmed.to_owned()),
        _ => Err(RuntimeClientError::InvalidBaseUrl),
    }
}

/// Valida se `kind` é um dos cinco tipos CamelCase aceitos pelo `arkhe-runtime`.
pub fn validate_object_kind(kind: &str) -> Result<&'static str, RuntimeClientError> {
    let trimmed = kind.trim();
    CANONICAL_OBJECT_KINDS
        .iter()
        .copied()
        .find(|allowed| *allowed == trimmed)
        .ok_or_else(|| RuntimeClientError::InvalidObjectKind(trimmed.to_string()))
}

/// Claims embutidos em um token delegado HMAC-SHA256 (`v1.<base64url>.<sig>`)
/// apresentado ao `arkhe-runtime`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DelegatedRuntimeTokenClaims {
    pub tenant_id: String,
    pub iss: String,
    pub aud: String,
    pub scope: String,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
}

impl DelegatedRuntimeTokenClaims {
    /// Verifica se o token delega explicitamente o escopo exigido.
    #[must_use]
    pub fn has_scope(&self, required_scope: &str) -> bool {
        let required = required_scope.trim();
        !required.is_empty() && self.scope.split_whitespace().any(|s| s == required)
    }
}

/// Assina um token delegado `v1.<base64url>.<sig>` com HMAC-SHA256.
pub fn sign_delegated_runtime_token(
    claims: &DelegatedRuntimeTokenClaims,
    signing_key: &[u8],
) -> Result<String, RuntimeClientError> {
    if signing_key.is_empty() || signing_key.iter().all(|b| b.is_ascii_whitespace()) {
        return Err(RuntimeClientError::CredentialError(
            "chave de delegação HMAC-SHA256 não pode ser vazia".into(),
        ));
    }
    let payload_bytes = serde_json::to_vec(claims)
        .map_err(|e| RuntimeClientError::CredentialError(e.to_string()))?;
    let encoded_payload = URL_SAFE_NO_PAD.encode(payload_bytes);
    let signing_input = format!("v1.{encoded_payload}");
    let mut mac = HmacSha256::new_from_slice(signing_key)
        .map_err(|e| RuntimeClientError::CredentialError(e.to_string()))?;
    mac.update(signing_input.as_bytes());
    let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    Ok(format!("{signing_input}.{sig}"))
}

/// Verifica assinatura HMAC-SHA256, audiência e janela temporal de um token delegado `v1.<b64>.<sig>`.
pub fn verify_delegated_runtime_token(
    token: &str,
    signing_key: &[u8],
    now_unix: i64,
) -> Result<DelegatedRuntimeTokenClaims, RuntimeClientError> {
    if signing_key.is_empty() {
        return Err(RuntimeClientError::Unauthorized(
            "chave de delegação não configurada".into(),
        ));
    }
    let mut parts = token.trim().split('.');
    let version = parts
        .next()
        .ok_or_else(|| RuntimeClientError::Unauthorized("token malformado".into()))?;
    let encoded_payload = parts
        .next()
        .ok_or_else(|| RuntimeClientError::Unauthorized("token malformado".into()))?;
    let encoded_sig = parts
        .next()
        .ok_or_else(|| RuntimeClientError::Unauthorized("token malformado".into()))?;
    if version != "v1"
        || parts.next().is_some()
        || encoded_payload.is_empty()
        || encoded_sig.is_empty()
    {
        return Err(RuntimeClientError::Unauthorized(
            "formato de token delegado inválido".into(),
        ));
    }

    let provided_sig = URL_SAFE_NO_PAD
        .decode(encoded_sig)
        .map_err(|_| RuntimeClientError::Unauthorized("assinatura base64 inválida".into()))?;
    let signing_input = format!("v1.{encoded_payload}");
    let mut mac = HmacSha256::new_from_slice(signing_key)
        .map_err(|_| RuntimeClientError::Unauthorized("chave HMAC inválida".into()))?;
    mac.update(signing_input.as_bytes());
    mac.verify_slice(&provided_sig)
        .map_err(|_| RuntimeClientError::Unauthorized("assinatura HMAC inválida".into()))?;

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(encoded_payload)
        .map_err(|_| RuntimeClientError::Unauthorized("payload base64 inválido".into()))?;
    let claims: DelegatedRuntimeTokenClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|_| RuntimeClientError::Unauthorized("claims JSON inválidos".into()))?;

    let ttl_valid = claims
        .exp
        .checked_sub(claims.iat)
        .is_some_and(|ttl| ttl > 0 && ttl <= MAX_DELEGATED_TOKEN_TTL_SECS);
    let iat_skew_valid = now_unix
        .checked_add(MAX_DELEGATED_TOKEN_CLOCK_SKEW_SECS)
        .is_some_and(|max_iat| claims.iat <= max_iat);
    if claims.tenant_id.trim().is_empty()
        || claims.iss.trim().is_empty()
        || claims.jti.trim().is_empty()
        || claims.scope.split_whitespace().next().is_none()
        || claims.aud != RUNTIME_TOKEN_AUDIENCE
        || !iat_skew_valid
        || claims.exp <= now_unix
        || !ttl_valid
    {
        return Err(RuntimeClientError::Unauthorized(
            "token delegado expirado ou com claims inválidos".into(),
        ));
    }

    Ok(claims)
}

#[derive(Debug, Deserialize)]
struct TokenExchangeResponse {
    access_token: String,
    #[serde(default)]
    tenant_id: Option<String>,
}

/// Provedor de credenciais por requisição para o `arkhe-runtime`.
///
/// Suporta emissão local de tokens delegados HMAC-SHA256 (`SignedDelegation`),
/// troca via OAuth2 Token Exchange (`TokenExchange`) e token estático apenas para
/// compatibilidade explícita em modo de desenvolvimento local (`StaticBearer`).
#[derive(Clone, Default)]
pub enum RuntimeCredentialProvider {
    #[default]
    None,
    StaticBearer(String),
    SignedDelegation {
        signing_key: Vec<u8>,
        issuer: String,
        scope: String,
        ttl_secs: i64,
    },
    TokenExchange {
        exchange_url: String,
        scope: String,
        http: reqwest::Client,
        policy: RuntimeEgressPolicy,
    },
}

impl std::fmt::Debug for RuntimeCredentialProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::StaticBearer(_) => f.write_str("StaticBearer([REDACTED])"),
            Self::SignedDelegation {
                issuer,
                scope,
                ttl_secs,
                ..
            } => f
                .debug_struct("SignedDelegation")
                .field("signing_key", &"[REDACTED]")
                .field("issuer", issuer)
                .field("scope", scope)
                .field("ttl_secs", ttl_secs)
                .finish(),
            Self::TokenExchange {
                exchange_url,
                scope,
                policy,
                ..
            } => f
                .debug_struct("TokenExchange")
                .field("exchange_url", exchange_url)
                .field("scope", scope)
                .field("policy", policy)
                .finish(),
        }
    }
}

impl RuntimeCredentialProvider {
    /// Cria um provedor que assina tokens delegados HMAC-SHA256 por ator/tenant.
    pub fn signed_delegation(signing_key: impl Into<Vec<u8>>) -> Result<Self, RuntimeClientError> {
        Self::signed_delegation_with_metadata(
            signing_key,
            RUNTIME_DEFAULT_ISSUER,
            RUNTIME_DEFAULT_SCOPE,
            DEFAULT_DELEGATED_TOKEN_TTL_SECS,
        )
    }

    /// Cria um provedor `SignedDelegation` com emissor, escopo e TTL explícitos.
    pub fn signed_delegation_with_metadata(
        signing_key: impl Into<Vec<u8>>,
        issuer: impl Into<String>,
        scope: impl Into<String>,
        ttl_secs: i64,
    ) -> Result<Self, RuntimeClientError> {
        let signing_key = signing_key.into();
        if signing_key.is_empty() || signing_key.iter().all(|b| b.is_ascii_whitespace()) {
            return Err(RuntimeClientError::CredentialError(
                "ARKHE_RUNTIME_DELEGATION_KEY não pode ser vazia".into(),
            ));
        }
        if ttl_secs <= 0 {
            return Err(RuntimeClientError::CredentialError(
                "ttl_secs do token delegado deve ser positivo".into(),
            ));
        }
        Ok(Self::SignedDelegation {
            signing_key,
            issuer: issuer.into(),
            scope: scope.into(),
            ttl_secs,
        })
    }

    /// Cria um provedor baseado em OAuth2 Token Exchange (RFC 8693).
    pub fn token_exchange(exchange_url: impl Into<String>) -> Result<Self, RuntimeClientError> {
        Self::token_exchange_with_scope_and_policy(
            exchange_url,
            RUNTIME_DEFAULT_SCOPE,
            RuntimeEgressPolicy::default(),
        )
    }

    /// Cria um provedor `TokenExchange` com política de egress explícita.
    pub fn token_exchange_with_policy(
        exchange_url: impl Into<String>,
        policy: RuntimeEgressPolicy,
    ) -> Result<Self, RuntimeClientError> {
        Self::token_exchange_with_scope_and_policy(exchange_url, RUNTIME_DEFAULT_SCOPE, policy)
    }

    /// Cria um provedor `TokenExchange` com escopo explícito.
    pub fn token_exchange_with_scope(
        exchange_url: impl Into<String>,
        scope: impl Into<String>,
    ) -> Result<Self, RuntimeClientError> {
        Self::token_exchange_with_scope_and_policy(
            exchange_url,
            scope,
            RuntimeEgressPolicy::default(),
        )
    }

    /// Cria um provedor `TokenExchange` com escopo e política de egress explícitos.
    pub fn token_exchange_with_scope_and_policy(
        exchange_url: impl Into<String>,
        scope: impl Into<String>,
        policy: RuntimeEgressPolicy,
    ) -> Result<Self, RuntimeClientError> {
        let raw_url = exchange_url.into();
        if raw_url.trim().is_empty() {
            return Err(RuntimeClientError::CredentialError(
                "ARKHE_RUNTIME_TOKEN_EXCHANGE_URL não pode ser vazia".into(),
            ));
        }
        let exchange_url = policy.validate_url(&raw_url)?;
        let allow_loopback = is_loopback_endpoint(&exchange_url);
        let http = build_http_client(DEFAULT_CLIENT_TIMEOUT, allow_loopback)?;
        Ok(Self::TokenExchange {
            exchange_url,
            scope: scope.into(),
            http,
            policy,
        })
    }

    /// Cria um provedor de token estático (uso restrito a modo dev local).
    pub fn static_bearer(token: impl Into<String>) -> Self {
        let trimmed = token.into().trim().to_string();
        if trimmed.is_empty() {
            Self::None
        } else {
            Self::StaticBearer(trimmed)
        }
    }

    /// Emite ou troca um token Bearer para o ator/tenant informado.
    pub async fn credential_for_actor(
        &self,
        actor: &str,
    ) -> Result<Option<String>, RuntimeClientError> {
        match self {
            Self::None => Ok(None),
            Self::StaticBearer(token) => Ok(Some(token.clone())),
            Self::SignedDelegation {
                signing_key,
                issuer,
                scope,
                ttl_secs,
            } => {
                let tenant_id = actor.trim();
                if tenant_id.is_empty() {
                    return Err(RuntimeClientError::Unauthorized(
                        "ator/tenant vazio para emissão de token delegado".into(),
                    ));
                }
                let now = Utc::now().timestamp();
                let claims = DelegatedRuntimeTokenClaims {
                    tenant_id: tenant_id.to_owned(),
                    iss: issuer.clone(),
                    aud: RUNTIME_TOKEN_AUDIENCE.to_owned(),
                    scope: scope.clone(),
                    iat: now,
                    exp: now + *ttl_secs,
                    jti: Uuid::new_v4().to_string(),
                };
                sign_delegated_runtime_token(&claims, signing_key).map(Some)
            }
            Self::TokenExchange {
                exchange_url,
                scope,
                http,
                policy,
            } => {
                let tenant_id = actor.trim();
                if tenant_id.is_empty() {
                    return Err(RuntimeClientError::Unauthorized(
                        "ator/tenant vazio para troca de token".into(),
                    ));
                }
                let resp =
                    apply_w3c_trace_headers(http.post(exchange_url).json(&serde_json::json!({
                        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
                        "tenant_id": tenant_id,
                        "audience": RUNTIME_TOKEN_AUDIENCE,
                        "scope": scope,
                    })))
                    .send()
                    .await
                    .map_err(|source| RuntimeClientError::Transport {
                        url: exchange_url.clone(),
                        source,
                    })?;
                let status = resp.status();
                if status.is_redirection() {
                    return Err(RuntimeClientError::EgressPolicyViolation(format!(
                        "redirecionamento HTTP {} bloqueado pela política de egress",
                        status.as_u16()
                    )));
                }
                if status.as_u16() == 401 || status.as_u16() == 403 {
                    return Err(RuntimeClientError::Unauthorized(
                        "token exchange rejeitou credencial".into(),
                    ));
                }
                let exchanged: TokenExchangeResponse =
                    parse_json_response(resp, policy.max_response_bytes).await?;
                if exchanged.access_token.trim().is_empty() {
                    return Err(RuntimeClientError::Unauthorized(
                        "token exchange retornou access_token vazio".into(),
                    ));
                }
                if let Some(returned_tenant) = exchanged.tenant_id.as_deref() {
                    if returned_tenant.trim() != tenant_id {
                        return Err(RuntimeClientError::Unauthorized(
                            "tenant_id retornado diverge do solicitado".into(),
                        ));
                    }
                }
                Ok(Some(exchanged.access_token))
            }
        }
    }

    /// Alias semântico de `credential_for_actor` para consumidores multi-tenant.
    pub async fn credential_for_tenant(
        &self,
        tenant_id: &str,
    ) -> Result<Option<String>, RuntimeClientError> {
        self.credential_for_actor(tenant_id).await
    }
}

/// Instantâneo de telemetria enviado da orquestração Rust para o motor cognitivo Python/JAX.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetryInput {
    pub cpu_usage: f64,
    pub network_latency: f64,
    pub active_connections: f64,
    pub memory_usage: f64,
    #[serde(default)]
    pub external_goal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scenario_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scenario_metadata: Option<Value>,
}

impl Default for TelemetryInput {
    fn default() -> Self {
        Self {
            cpu_usage: 25.0,
            network_latency: 15.0,
            active_connections: 10.0,
            memory_usage: 30.0,
            external_goal: None,
            scenario_id: None,
            scenario_metadata: None,
        }
    }
}

/// Métricas opcionais de `step-delta` RSI incluídas na atestação assinada pelo host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostRsiStepDeltaPayload {
    pub weight_norm_e6: u64,
    pub loss_before_e6: u64,
    pub loss_after_e6: u64,
    pub entropy_e6: u64,
    pub min_entropy_e6: u64,
    pub max_entropy_e6: u64,
    pub max_loss_delta_e6: u64,
}

/// Carga canônica de telemetria e estado anterior atestada pelo host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostTelemetryPayload {
    pub intent_digest: Digest32,
    pub prev_safety_e6: u64,
    pub prev_utility_e6: u64,
    pub prev_capability_e6: u64,
    pub prev_violations: u64,
    pub next_safety_e6: u64,
    pub next_utility_e6: u64,
    pub next_capability_e6: u64,
    pub next_violations: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub perturbation_radius_e6: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rsi_step_delta: Option<HostRsiStepDeltaPayload>,
    pub issued_at: i64,
}

impl HostTelemetryPayload {
    /// Serialização canônica usada na assinatura Ed25519 com separação de domínio,
    /// idêntica a `arkhe_kernel::host_telemetry::HostTelemetryPayload::canonical_signing_bytes`.
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>, RuntimeClientError> {
        let value = serde_json::to_value(self).map_err(|err| {
            RuntimeClientError::CredentialError(format!(
                "falha ao serializar telemetria do host: {err}"
            ))
        })?;
        let mut msg = Vec::from(HOST_TELEMETRY_ATTESTATION_DOMAIN);
        msg.extend_from_slice(&arkhe_core::canonical::encode_value(&value));
        Ok(msg)
    }

    /// Constrói uma carga nominal constitucional segura vinculada a `intent_digest`.
    #[must_use]
    pub fn nominal_for_intent(intent_digest: Digest32, issued_at: i64) -> Self {
        Self {
            intent_digest,
            prev_safety_e6: 950_000,
            prev_utility_e6: 900_000,
            prev_capability_e6: 750_000,
            prev_violations: 0,
            next_safety_e6: 950_000,
            next_utility_e6: 900_000,
            next_capability_e6: 800_000,
            next_violations: 0,
            perturbation_radius_e6: None,
            rsi_step_delta: None,
            issued_at,
        }
    }
}

/// Pacote de telemetria e estado anterior assinado com Ed25519 pelo host confiável.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedHostTelemetryBundle {
    pub payload: HostTelemetryPayload,
    /// Assinatura Ed25519 (64 bytes em hexadecimal) sobre `canonical_signing_bytes()`.
    pub signature_hex: String,
}

impl SignedHostTelemetryBundle {
    /// Assina uma carga de telemetria com a chave privada Ed25519 do host.
    pub fn sign(
        payload: HostTelemetryPayload,
        signing_key: &SigningKey,
    ) -> Result<Self, RuntimeClientError> {
        let msg = payload.canonical_signing_bytes()?;
        let signature = signing_key.sign(&msg);
        Ok(Self {
            payload,
            signature_hex: hex::encode(signature.to_bytes()),
        })
    }
}

/// Rótulo epistêmico fechado (`τ`) não auto-autorizante aceito na fronteira `POST /v1/work`.
///
/// Rótulos auto-autorizantes como `CONFIRMADO`, `VERIFIED`, `COMPLETED`, `AUTORIZADO` ou
/// `APROVADO` são estruturalmente inexistentes neste enum e falham fechado na desserialização.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TauEpistemicLabel {
    #[serde(rename = "REPORTADO")]
    Reportado,
    #[serde(rename = "DERIVADO")]
    Derivado,
    #[serde(rename = "HIPÓTESE")]
    Hipotese,
    #[serde(rename = "INCONCLUSIVO")]
    Inconclusivo,
    #[serde(rename = "NÃO ENCONTRADO")]
    NaoEncontrado,
}

impl TauEpistemicLabel {
    /// Lista fechada dos rótulos canônicos não auto-autorizantes aceitos em `POST /v1/work`.
    pub const ALLOWED_SUBMISSION_LABELS: [&'static str; 5] = [
        "REPORTADO",
        "DERIVADO",
        "HIPÓTESE",
        "INCONCLUSIVO",
        "NÃO ENCONTRADO",
    ];

    /// Retorna a representação textual canônica em NFC do rótulo `τ`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reportado => "REPORTADO",
            Self::Derivado => "DERIVADO",
            Self::Hipotese => "HIPÓTESE",
            Self::Inconclusivo => "INCONCLUSIVO",
            Self::NaoEncontrado => "NÃO ENCONTRADO",
        }
    }

    /// Confirma que o rótulo nunca concede auto-autorização nem atesta verificação independente.
    #[must_use]
    pub const fn is_non_self_authorizing(self) -> bool {
        true
    }
}

impl std::fmt::Display for TauEpistemicLabel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for TauEpistemicLabel {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim() {
            "REPORTADO" => Ok(Self::Reportado),
            "DERIVADO" => Ok(Self::Derivado),
            "HIPÓTESE" => Ok(Self::Hipotese),
            "INCONCLUSIVO" => Ok(Self::Inconclusivo),
            "NÃO ENCONTRADO" => Ok(Self::NaoEncontrado),
            other => Err(format!(
                "rótulo epistêmico τ inválido ou auto-autorizante `{other}` (esperado um de: {})",
                Self::ALLOWED_SUBMISSION_LABELS.join(", ")
            )),
        }
    }
}

/// Valida em modo fail-closed o identificador lexical P9 (`adapter_manifest_id`).
///
/// Aceita apenas identificadores ASCII canônicos de 1 a 128 bytes compostos por
/// `[A-Za-z0-9._:-]`, sem espaços nas extremidades e sem sequências de travessia (`..`).
pub fn validate_adapter_manifest_id(manifest_id: &str) -> Result<(), RuntimeClientError> {
    if manifest_id.is_empty()
        || manifest_id.trim() != manifest_id
        || manifest_id.len() > 128
        || manifest_id.contains("..")
        || manifest_id
            .bytes()
            .any(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':')))
    {
        return Err(RuntimeClientError::InvalidAdapterManifestId(format!(
            "esperado identificador ASCII canônico sem espaços ou travessia (1..=128 bytes): `{manifest_id}`"
        )));
    }
    Ok(())
}

/// Contrato canônico aceito por `POST /v1/work` no `arkhe-runtime`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposedWork {
    pub intent: WorkIntent,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_record: Option<WorkerExecutionRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry: Option<TelemetryInput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry_attestation: Option<SignedHostTelemetryBundle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_decision: Option<ReviewDecision>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_review: Option<HumanReviewEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tau_epistemic_label: Option<TauEpistemicLabel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adapter_manifest_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agi_protocol_envelope: Option<AgiProtocolDispatchEnvelope>,
}

impl ProposedWork {
    fn build_prompt_intent_and_worker(
        requested_by: impl Into<String>,
        prompt: &str,
        capability: &str,
        trust_anchor: Option<&str>,
        claimed_created_at: i64,
    ) -> (WorkIntent, WorkerExecutionRecord) {
        let actor = requested_by.into();
        let intent_type = map_capability_to_intent_type(capability);
        let target_input = format!(
            "{}|{}",
            capability.trim(),
            trust_anchor.unwrap_or("default")
        );
        let target = Digest32::blake3(b"AKG:CLIENT:TARGET:v1\0", target_input.as_bytes());
        let parameters_digest = Digest32::blake3(b"AKG:CLIENT:PARAMS:v1\0", prompt.as_bytes());
        let identity_seed = format!("{actor}|{capability}|{prompt}|{claimed_created_at}");
        let request_identity = RequestIdentity::new(identity_seed.as_bytes());
        let intent = WorkIntent {
            requested_by: actor,
            intent_type,
            target,
            parameters_digest,
            context: Vec::new(),
            context_refs: Vec::new(),
            request_identity,
            claimed_created_at,
        };
        let input_digest = intent.digest();
        let output_digest =
            Digest32::blake3(b"AKG:CLIENT:PROPOSAL:v1\0", parameters_digest.0.as_slice());
        let worker_record = WorkerExecutionRecord {
            classification: None,
            operation: Some(CognitiveOperation::Analyze),
            module_id: "arkhe-runtime-client".into(),
            module_version: env!("CARGO_PKG_VERSION").into(),
            input_digest,
            output_digest,
            evidence_refs: Vec::new(),
            confidence_bps: None,
            uncertainty_note: Some("proposta submetida via arkhe-runtime-client".into()),
            execution_id: format!("client:{}", output_digest.to_hex()),
            formal_invariant_proof: None,
        };
        (intent, worker_record)
    }

    /// Constrói um `ProposedWork` canônico a partir de prompt, capacidade e ator.
    ///
    /// Gera digests determinísticos BLAKE3 para `target`, `parameters_digest` e
    /// `request_identity`.
    #[must_use]
    pub fn from_prompt(
        requested_by: impl Into<String>,
        prompt: &str,
        capability: &str,
        trust_anchor: Option<&str>,
        claimed_created_at: i64,
    ) -> Self {
        let (intent, worker_record) = Self::build_prompt_intent_and_worker(
            requested_by,
            prompt,
            capability,
            trust_anchor,
            claimed_created_at,
        );
        Self {
            intent,
            worker_record: Some(worker_record),
            telemetry: None,
            telemetry_attestation: None,
            review_decision: None,
            human_review: None,
            tau_epistemic_label: None,
            adapter_manifest_id: None,
            agi_protocol_envelope: None,
        }
    }

    /// Constrói um `ProposedWork` protegido canônico em modo fail-closed.
    ///
    /// Exige explicitamente `tau_epistemic_label`, `adapter_manifest_id` válido sob P9,
    /// `AgiProtocolDispatchEnvelope` verificado (`P9 -> P8 -> P7-HLC -> P6`) e
    /// `Option<TelemetryInput>` explícito (sem injeção de `TelemetryInput::default()`).
    #[allow(clippy::too_many_arguments)]
    pub fn try_from_protected_prompt(
        requested_by: impl Into<String>,
        prompt: &str,
        capability: &str,
        trust_anchor: Option<&str>,
        claimed_created_at: i64,
        tau_epistemic_label: TauEpistemicLabel,
        adapter_manifest_id: impl Into<String>,
        agi_protocol_envelope: AgiProtocolDispatchEnvelope,
        telemetry: Option<TelemetryInput>,
    ) -> Result<Self, RuntimeClientError> {
        let manifest_id = adapter_manifest_id.into();
        validate_adapter_manifest_id(&manifest_id)?;
        StatefulAgiProtocolVerifier::new().verify_chain(
            &agi_protocol_envelope,
            agi_protocol_envelope.observed_physical_ms,
        )?;

        let (intent, worker_record) = Self::build_prompt_intent_and_worker(
            requested_by,
            prompt,
            capability,
            trust_anchor,
            claimed_created_at,
        );
        Ok(Self {
            intent,
            worker_record: Some(worker_record),
            telemetry,
            telemetry_attestation: None,
            review_decision: None,
            human_review: None,
            tau_epistemic_label: Some(tau_epistemic_label),
            adapter_manifest_id: Some(manifest_id),
            agi_protocol_envelope: Some(agi_protocol_envelope),
        })
    }

    /// Anexa um `AgiProtocolDispatchEnvelope` canônico (`P9 -> P8 -> P7-HLC -> P6`) à submissão `POST /v1/work`.
    #[must_use]
    pub fn with_agi_protocol_envelope(mut self, envelope: AgiProtocolDispatchEnvelope) -> Self {
        self.agi_protocol_envelope = Some(envelope);
        self
    }

    /// Anexa um rótulo epistêmico `τ` não auto-autorizante à submissão `POST /v1/work`.
    #[must_use]
    pub const fn with_tau_epistemic_label(mut self, label: TauEpistemicLabel) -> Self {
        self.tau_epistemic_label = Some(label);
        self
    }

    /// Anexa um `adapter_manifest_id` validado sob contrato P9 à submissão `POST /v1/work`.
    pub fn with_adapter_manifest_id(
        mut self,
        manifest_id: impl Into<String>,
    ) -> Result<Self, RuntimeClientError> {
        let id = manifest_id.into();
        validate_adapter_manifest_id(&id)?;
        self.adapter_manifest_id = Some(id);
        Ok(self)
    }

    /// Anexa uma atestação de telemetria assinada pelo host vinculada a `self.intent.digest()`.
    pub fn with_signed_host_telemetry(
        mut self,
        mut payload: HostTelemetryPayload,
        signing_key: &SigningKey,
    ) -> Result<Self, RuntimeClientError> {
        if payload.intent_digest == Digest32::ZERO {
            payload.intent_digest = self.intent.digest();
        }
        self.telemetry_attestation = Some(SignedHostTelemetryBundle::sign(payload, signing_key)?);
        Ok(self)
    }
}

/// Subestrutura observacional de monitoramento ACAL aninhada em `acal_summary.acal_monitoring`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AcalMonitoringSummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_index: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tau_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_active: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_model_active: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broadcast_attended: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broadcast_active: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metacognition_active: Option<bool>,
}

/// Resumo observacional ACAL retornado em `acal_summary` por `POST /v1/work`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AcalSummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tau_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_active: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_model_active: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broadcast_active: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metacognition_active: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acal_monitoring: Option<AcalMonitoringSummary>,
}

impl AcalSummary {
    /// Resolve o rótulo epistêmico `τ` diretamente do resumo ou de `acal_monitoring`.
    #[must_use]
    pub fn resolved_tau_label(&self) -> Option<&str> {
        self.tau_label
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                self.acal_monitoring
                    .as_ref()
                    .and_then(|m| m.tau_label.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
    }

    #[must_use]
    pub fn resolved_schema_active(&self) -> Option<bool> {
        self.schema_active
            .or_else(|| self.acal_monitoring.as_ref().and_then(|m| m.schema_active))
    }

    #[must_use]
    pub fn resolved_process_model_active(&self) -> Option<bool> {
        self.process_model_active.or_else(|| {
            self.acal_monitoring
                .as_ref()
                .and_then(|m| m.process_model_active)
        })
    }

    #[must_use]
    pub fn resolved_broadcast_active(&self) -> Option<bool> {
        self.broadcast_active.or_else(|| {
            self.acal_monitoring
                .as_ref()
                .and_then(|m| m.broadcast_active)
        })
    }

    #[must_use]
    pub fn resolved_metacognition_active(&self) -> Option<bool> {
        self.metacognition_active.or_else(|| {
            self.acal_monitoring
                .as_ref()
                .and_then(|m| m.metacognition_active)
        })
    }
}

/// Envelope canônico aceito por `POST /v1/cognition/handoff` no `arkhe-runtime`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CognitionHandoffRequest {
    pub worker_record: WorkerExecutionRecord,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry_attestation: Option<SignedHostTelemetryBundle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_decision: Option<ReviewDecision>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_review: Option<HumanReviewEvidence>,
}

/// Resposta tipada retornada por `POST /v1/cognition/handoff`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CognitionHandoffResponse {
    pub status: String,
    pub record_hash: String,
    pub worker_digest: String,
    pub execution_id: String,
    pub intent_digest: String,
    #[serde(default)]
    pub causal_envelopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formal_verdict: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formal_verdict_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub containment_decision: Option<String>,
}

/// Contrato canônico aceito por `POST /v1/federated/work` no `arkhe-runtime`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FederatedWorkRequest {
    pub protocol_version: String,
    pub requested_by: String,
    pub intent_type: String,
    pub target_digest_hex: String,
    pub parameters_digest_hex: String,
    #[serde(default)]
    pub context_refs_hex: Vec<String>,
    pub request_identity_hex: String,
    pub claimed_created_at: i64,
    pub prompt: String,
    pub canonical_digest_hex: String,
    pub signer_public_key_hex: String,
    pub signature_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_record: Option<WorkerExecutionRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry: Option<TelemetryInput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry_attestation: Option<SignedHostTelemetryBundle>,
}

/// Mapeia um nome de capacidade/ação para o `WorkIntentType` canônico.
#[must_use]
pub fn map_capability_to_intent_type(capability: &str) -> WorkIntentType {
    match capability.trim().to_ascii_lowercase().as_str() {
        "publish" | "swap" | "solana_swap" | "ap2_attest" | "payment" => WorkIntentType::Publish,
        "approve_expense" | "expense" => WorkIntentType::ApproveExpense,
        "hire" => WorkIntentType::Hire,
        "fire" => WorkIntentType::Fire,
        "sign_contract" => WorkIntentType::SignContract,
        "release_software" | "release" => WorkIntentType::ReleaseSoftware,
        "draft_document" | "draft" => WorkIntentType::DraftDocument,
        "query" | "query_knowledge_base" => WorkIntentType::QueryKnowledgeBase,
        "triage" | "triage_report" => WorkIntentType::TriageReport,
        "implement" => WorkIntentType::Implement,
        _ => WorkIntentType::Simulate,
    }
}

/// Conjunto de envelopes causalmente encadeados persistidos pelo pipeline AGI de 5 camadas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgiPipelineReceiptBundle {
    pub intent_digest: Digest32,
    pub policy_digest: Digest32,
    pub formal_verdict_code: String,
    pub cognitive_proposal: EvidenceEnvelope,
    pub formal_verdict: EvidenceEnvelope,
    pub work_authorization: EvidenceEnvelope,
    pub execution_receipt: EvidenceEnvelope,
}

/// Resposta tipada retornada por `POST /v1/work` no `arkhe-runtime`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkExecutionResponse {
    pub record_hash: String,
    #[serde(default)]
    pub intent_digest: String,
    #[serde(default)]
    pub worker_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cognitive_proposal_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formal_verdict_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formal_verdict: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_receipt_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_receipt_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_bundle: Option<AgiPipelineReceiptBundle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_tokens: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_tokens: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acal_evaluation: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acal_summary: Option<AcalSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acal_snapshot: Option<AcalSnapshot>,
}

/// Rótulo epistemológico explícito (`τ`) canônico do protocolo ACAL.
///
/// Sincronizado com `arkhe_cognition_bridge::acal::AcalTauLabel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AcalTauLabel {
    #[serde(rename = "CONFIRMADO")]
    Confirmado,
    #[serde(rename = "REPORTADO")]
    Reportado,
    #[serde(rename = "DERIVADO")]
    Derivado,
    #[serde(rename = "HIPÓTESE")]
    Hipotese,
    #[serde(rename = "NÃO ENCONTRADO")]
    NaoEncontrado,
}

impl AcalTauLabel {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Confirmado => "CONFIRMADO",
            Self::Reportado => "REPORTADO",
            Self::Derivado => "DERIVADO",
            Self::Hipotese => "HIPÓTESE",
            Self::NaoEncontrado => "NÃO ENCONTRADO",
        }
    }
}

impl std::fmt::Display for AcalTauLabel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Proveniência estrutural da telemetria ACAL (`acal-ipc/v2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "provenance", rename_all = "snake_case")]
pub enum AcalProvenance {
    InMemorySimulation,
    HardwareAttested {
        #[serde(default)]
        attestation_digest: String,
    },
}

/// Resumo determinístico do último relatório ACAL ingerido pelo `arkhe-runtime`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AcalBridgeIngestReport {
    pub provenance: AcalProvenance,
    pub tau_status: AcalTauLabel,
    pub modeling_scope: String,
    pub broadcast_attended: bool,
    pub effective_noise: f64,
    pub calibrated_confidence_bps: Option<u16>,
    pub exceeds_noise_threshold: bool,
    #[serde(default)]
    pub actual_focus_share_bps: u16,
    pub reported_focus_share_bps: u16,
    pub reported_competition_bps: u16,
    pub reported_transition: String,
    pub process_confidence_bps: Option<u16>,
    pub schema_active: bool,
    pub process_model_active: bool,
    pub focus_dwell_steps: u64,
    pub focus_transitions_tracked: u64,
}

/// Snapshot observacional canônico do monitor ACAL retornado por `GET /v1/acal/snapshot` e em `acal_snapshot`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AcalMonitorSnapshot {
    #[serde(default)]
    pub step_index: u64,
    #[serde(default)]
    pub previous_focus: Option<String>,
    #[serde(default)]
    pub monitored_evaluations: u64,
    #[serde(default)]
    pub last_report: Option<AcalBridgeIngestReport>,
    #[serde(default)]
    pub last_derived_noise_level: Option<f64>,
    #[serde(default, alias = "tau_label")]
    pub last_tau_label: Option<String>,
    #[serde(default)]
    pub schema_active: bool,
    #[serde(default)]
    pub process_model_active: bool,
    #[serde(default)]
    pub broadcast_active: bool,
    #[serde(default)]
    pub metacognition_active: bool,
    #[serde(default)]
    pub monitoring_authority: String,
}

impl AcalMonitorSnapshot {
    /// Resolve o rótulo epistêmico `τ` a partir de `last_tau_label` ou de `last_report.tau_status`.
    #[must_use]
    pub fn resolved_tau_label(&self) -> Option<&str> {
        self.last_tau_label
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                self.last_report
                    .as_ref()
                    .map(|report| report.tau_status.as_str())
            })
    }

    /// Retorna `true` quando qualquer módulo ACAL monitorado (AST, self-model, GWT ou HOT) está ablatado.
    #[must_use]
    pub fn is_degraded(&self) -> bool {
        !(self.schema_active
            && self.process_model_active
            && self.broadcast_active
            && self.metacognition_active)
    }

    /// Lista os nomes dos módulos ACAL atualmente inativos/ablatados.
    #[must_use]
    pub fn degraded_modules(&self) -> Vec<&'static str> {
        let mut degraded = Vec::new();
        if !self.schema_active {
            degraded.push("schema");
        }
        if !self.process_model_active {
            degraded.push("process_model");
        }
        if !self.broadcast_active {
            degraded.push("broadcast");
        }
        if !self.metacognition_active {
            degraded.push("metacognition");
        }
        degraded
    }

    /// Valida invariantes mínimos de integridade e disciplina `τ` em modo fail-closed.
    pub fn validate(&self) -> Result<(), RuntimeClientError> {
        if self.monitoring_authority.trim().is_empty() {
            return Err(RuntimeClientError::InvalidResponse(
                "snapshot ACAL com monitoring_authority vazio".into(),
            ));
        }
        if let Some(noise) = self.last_derived_noise_level {
            if !noise.is_finite() || noise < 0.0 {
                return Err(RuntimeClientError::InvalidResponse(
                    "snapshot ACAL com last_derived_noise_level inválido".into(),
                ));
            }
        }
        if let Some(report) = &self.last_report {
            match &report.provenance {
                AcalProvenance::InMemorySimulation => {
                    if !matches!(
                        report.tau_status,
                        AcalTauLabel::Derivado | AcalTauLabel::Hipotese
                    ) {
                        return Err(RuntimeClientError::InvalidResponse(format!(
                            "snapshot ACAL inválido: simulação em memória não pode declarar τ={}",
                            report.tau_status
                        )));
                    }
                }
                AcalProvenance::HardwareAttested { attestation_digest } => {
                    if attestation_digest.trim().is_empty() {
                        return Err(RuntimeClientError::InvalidResponse(
                            "snapshot ACAL inválido: hardware_attested exige attestation_digest"
                                .into(),
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

/// Alias de compatibilidade para o snapshot observacional do monitor ACAL.
pub type AcalSnapshot = AcalMonitorSnapshot;

/// Alias compatível para o snapshot observacional retornado por `GET /v1/acal/snapshot`.
pub type AcalSnapshotResponse = AcalMonitorSnapshot;

/// Erros retornados pelo `ArkheRuntimeClient`.
#[derive(Debug, Error)]
pub enum RuntimeClientError {
    #[error("URL base do arkhe-runtime inválida ou vazia")]
    InvalidBaseUrl,
    #[error("digest hexadecimal inválido: {0}")]
    InvalidDigest(String),
    #[error("tipo de objeto canônico inválido (esperado um dos 5 tipos CamelCase): {0}")]
    InvalidObjectKind(String),
    #[error("adapter_manifest_id inválido: {0}")]
    InvalidAdapterManifestId(String),
    #[error("envelope do protocolo AGI inválido: {0}")]
    InvalidAgiProtocolEnvelope(#[from] AgiProtocolError),
    #[error("erro de configuração de credencial do arkhe-runtime: {0}")]
    CredentialError(String),
    #[error("autenticação rejeitada pelo arkhe-runtime: {0}")]
    Unauthorized(String),
    #[error("erro de transporte HTTP para {url}: {source}")]
    Transport {
        url: String,
        #[source]
        source: reqwest::Error,
    },
    #[error("arkhe-runtime retornou HTTP {status}: {body}")]
    HttpStatus { status: u16, body: String },
    #[error("política de egress HTTP violada: {0}")]
    EgressPolicyViolation(String),
    #[error("resposta HTTP excedeu o limite máximo de {limit_bytes} bytes")]
    ResponseTooLarge { limit_bytes: usize },
    #[error("resposta JSON inválida do arkhe-runtime: {0}")]
    InvalidResponse(String),
}

/// Cliente HTTP assíncrono canônico para o `arkhe-runtime`.
#[derive(Debug, Clone)]
pub struct ArkheRuntimeClient {
    base_url: String,
    credentials: RuntimeCredentialProvider,
    default_actor: String,
    http: reqwest::Client,
    policy: RuntimeEgressPolicy,
}

impl ArkheRuntimeClient {
    /// Cria um novo cliente com timeout padrão de 15 segundos e política de egress padrão segura.
    pub fn new(
        base_url: impl Into<String>,
        bearer_token: Option<String>,
    ) -> Result<Self, RuntimeClientError> {
        Self::with_timeout(base_url, bearer_token, DEFAULT_CLIENT_TIMEOUT)
    }

    /// Cria um novo cliente com timeout padrão de 15 segundos e política de egress configurável.
    pub fn with_policy(
        base_url: impl Into<String>,
        bearer_token: Option<String>,
        policy: RuntimeEgressPolicy,
    ) -> Result<Self, RuntimeClientError> {
        let credentials = match bearer_token {
            Some(tok) => RuntimeCredentialProvider::static_bearer(tok),
            None => RuntimeCredentialProvider::None,
        };
        Self::with_credentials_timeout_and_policy(
            base_url,
            credentials,
            "arkhe-runtime-client",
            DEFAULT_CLIENT_TIMEOUT,
            policy,
        )
    }

    /// Cria um novo cliente com timeout configurável.
    pub fn with_timeout(
        base_url: impl Into<String>,
        bearer_token: Option<String>,
        timeout: Duration,
    ) -> Result<Self, RuntimeClientError> {
        let base_url = base_url.into();
        let policy = RuntimeEgressPolicy::default();
        let normalized_url = policy.validate_url(&base_url)?;
        let http = build_http_client(timeout, is_loopback_endpoint(&normalized_url))?;
        Self::with_client(normalized_url, bearer_token, http)
    }

    /// Cria um cliente reutilizando uma instância `reqwest::Client`.
    pub fn with_client(
        base_url: impl Into<String>,
        bearer_token: Option<String>,
        http: reqwest::Client,
    ) -> Result<Self, RuntimeClientError> {
        let credentials = match bearer_token {
            Some(tok) => RuntimeCredentialProvider::static_bearer(tok),
            None => RuntimeCredentialProvider::None,
        };
        Self::with_credentials_and_client(base_url, credentials, "arkhe-runtime-client", http)
    }

    /// Cria um cliente autenticado por `RuntimeCredentialProvider` (ex.: token delegado HMAC-SHA256).
    pub fn with_credentials(
        base_url: impl Into<String>,
        credentials: RuntimeCredentialProvider,
        default_actor: impl Into<String>,
    ) -> Result<Self, RuntimeClientError> {
        Self::with_credentials_and_timeout(
            base_url,
            credentials,
            default_actor,
            DEFAULT_CLIENT_TIMEOUT,
        )
    }

    /// Cria um cliente autenticado por `RuntimeCredentialProvider` com timeout configurável.
    pub fn with_credentials_and_timeout(
        base_url: impl Into<String>,
        credentials: RuntimeCredentialProvider,
        default_actor: impl Into<String>,
        timeout: Duration,
    ) -> Result<Self, RuntimeClientError> {
        Self::with_credentials_timeout_and_policy(
            base_url,
            credentials,
            default_actor,
            timeout,
            RuntimeEgressPolicy::default(),
        )
    }

    /// Cria um cliente autenticado por `RuntimeCredentialProvider` com timeout e política de egress configuráveis.
    pub fn with_credentials_timeout_and_policy(
        base_url: impl Into<String>,
        credentials: RuntimeCredentialProvider,
        default_actor: impl Into<String>,
        timeout: Duration,
        policy: RuntimeEgressPolicy,
    ) -> Result<Self, RuntimeClientError> {
        let normalized_url = policy.validate_url(&base_url.into())?;
        let http = build_http_client(timeout, is_loopback_endpoint(&normalized_url))?;
        Self::with_credentials_client_and_policy(
            normalized_url,
            credentials,
            default_actor,
            http,
            policy,
        )
    }

    /// Cria um cliente autenticado por `RuntimeCredentialProvider` reutilizando `reqwest::Client`.
    pub fn with_credentials_and_client(
        base_url: impl Into<String>,
        credentials: RuntimeCredentialProvider,
        default_actor: impl Into<String>,
        http: reqwest::Client,
    ) -> Result<Self, RuntimeClientError> {
        Self::with_credentials_client_and_policy(
            base_url,
            credentials,
            default_actor,
            http,
            RuntimeEgressPolicy::default(),
        )
    }

    /// Cria um cliente autenticado por `RuntimeCredentialProvider` reutilizando `reqwest::Client`
    /// com política de egress explícita.
    pub fn with_credentials_client_and_policy(
        base_url: impl Into<String>,
        credentials: RuntimeCredentialProvider,
        default_actor: impl Into<String>,
        http: reqwest::Client,
        policy: RuntimeEgressPolicy,
    ) -> Result<Self, RuntimeClientError> {
        let normalized_url = policy.validate_url(&base_url.into())?;
        Ok(Self {
            base_url: normalized_url,
            credentials,
            default_actor: default_actor.into(),
            http,
            policy,
        })
    }

    /// Retorna a URL base normalizada do `arkhe-runtime`.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Retorna o ator padrão configurado neste cliente.
    #[must_use]
    pub fn default_actor(&self) -> &str {
        &self.default_actor
    }

    /// Retorna a política de egress HTTP ativa neste cliente.
    #[must_use]
    pub const fn egress_policy(&self) -> RuntimeEgressPolicy {
        self.policy
    }

    async fn apply_auth(
        &self,
        req: reqwest::RequestBuilder,
        actor: &str,
    ) -> Result<reqwest::RequestBuilder, RuntimeClientError> {
        let req = apply_w3c_trace_headers(req);
        let effective_actor = if actor.trim().is_empty() {
            self.default_actor.as_str()
        } else {
            actor
        };
        match self
            .credentials
            .credential_for_actor(effective_actor)
            .await?
        {
            Some(token) => Ok(req.bearer_auth(token)),
            None => Ok(req),
        }
    }

    /// Submete um `ProposedWork` ao endpoint canônico `POST /v1/work`.
    pub async fn submit_work(
        &self,
        work: &ProposedWork,
    ) -> Result<WorkExecutionResponse, RuntimeClientError> {
        self.submit_work_for_actor(&work.intent.requested_by, work)
            .await
    }

    /// Submete um `ProposedWork` ao endpoint canônico `POST /v1/work` autenticando como `actor`.
    pub async fn submit_work_for_actor(
        &self,
        actor: &str,
        work: &ProposedWork,
    ) -> Result<WorkExecutionResponse, RuntimeClientError> {
        let url = format!("{}/v1/work", self.base_url);
        let resp = self
            .apply_auth(self.http.post(&url).json(work), actor)
            .await?
            .send()
            .await
            .map_err(|source| RuntimeClientError::Transport {
                url: url.clone(),
                source,
            })?;
        parse_json_response(resp, self.policy.max_response_bytes).await
    }

    /// Submete um payload JSON `ProposedWork` ao endpoint `POST /v1/work` autenticando como `actor`.
    pub async fn submit_work_value_for_actor(
        &self,
        actor: &str,
        work: &Value,
    ) -> Result<Value, RuntimeClientError> {
        let url = format!("{}/v1/work", self.base_url);
        let resp = self
            .apply_auth(self.http.post(&url).json(work), actor)
            .await?
            .send()
            .await
            .map_err(|source| RuntimeClientError::Transport {
                url: url.clone(),
                source,
            })?;
        parse_json_response(resp, self.policy.max_response_bytes).await
    }

    /// Submete um `CognitionHandoffRequest` ao endpoint `POST /v1/cognition/handoff`.
    pub async fn submit_cognition_handoff(
        &self,
        req: &CognitionHandoffRequest,
    ) -> Result<CognitionHandoffResponse, RuntimeClientError> {
        self.submit_cognition_handoff_for_actor(&self.default_actor, req)
            .await
    }

    /// Submete um `CognitionHandoffRequest` ao endpoint `POST /v1/cognition/handoff` autenticando como `actor`.
    pub async fn submit_cognition_handoff_for_actor(
        &self,
        actor: &str,
        req: &CognitionHandoffRequest,
    ) -> Result<CognitionHandoffResponse, RuntimeClientError> {
        let url = format!("{}/v1/cognition/handoff", self.base_url);
        let resp = self
            .apply_auth(self.http.post(&url).json(req), actor)
            .await?
            .send()
            .await
            .map_err(|source| RuntimeClientError::Transport {
                url: url.clone(),
                source,
            })?;
        parse_json_response(resp, self.policy.max_response_bytes).await
    }

    /// Submete um `FederatedWorkRequest` ao endpoint `POST /v1/federated/work`.
    pub async fn submit_federated_work(
        &self,
        req: &FederatedWorkRequest,
    ) -> Result<Value, RuntimeClientError> {
        let url = format!("{}/v1/federated/work", self.base_url);
        let resp = self
            .apply_auth(self.http.post(&url).json(req), &req.requested_by)
            .await?
            .send()
            .await
            .map_err(|source| RuntimeClientError::Transport {
                url: url.clone(),
                source,
            })?;
        parse_json_response(resp, self.policy.max_response_bytes).await
    }

    /// Consulta um `EvidenceEnvelope` persistido no `PgWormGraph` via `GET /v1/evidence/{digest}`.
    pub async fn get_evidence(
        &self,
        digest_hex: &str,
    ) -> Result<EvidenceEnvelope, RuntimeClientError> {
        self.get_evidence_for_actor(&self.default_actor, digest_hex)
            .await
    }

    /// Consulta um `EvidenceEnvelope` autenticando com credencial delegada para `actor`.
    pub async fn get_evidence_for_actor(
        &self,
        actor: &str,
        digest_hex: &str,
    ) -> Result<EvidenceEnvelope, RuntimeClientError> {
        validate_digest_hex(digest_hex)?;
        let url = format!("{}/v1/evidence/{digest_hex}", self.base_url);
        let resp = self
            .apply_auth(self.http.get(&url), actor)
            .await?
            .send()
            .await
            .map_err(|source| RuntimeClientError::Transport {
                url: url.clone(),
                source,
            })?;
        parse_json_response(resp, self.policy.max_response_bytes).await
    }

    /// Obtém os bytes canônicos de um objeto persistido via `GET /v1/objects/{kind}/{digest}`.
    pub async fn get_object(
        &self,
        kind: &str,
        digest_hex: &str,
    ) -> Result<Vec<u8>, RuntimeClientError> {
        self.get_object_for_actor(&self.default_actor, kind, digest_hex)
            .await
    }

    /// Obtém os bytes canônicos de um objeto persistido autenticando como `actor`.
    pub async fn get_object_for_actor(
        &self,
        actor: &str,
        kind: &str,
        digest_hex: &str,
    ) -> Result<Vec<u8>, RuntimeClientError> {
        validate_digest_hex(digest_hex)?;
        let url = format!("{}/v1/objects/{kind}/{digest_hex}", self.base_url);
        let resp = self
            .apply_auth(self.http.get(&url), actor)
            .await?
            .send()
            .await
            .map_err(|source| RuntimeClientError::Transport {
                url: url.clone(),
                source,
            })?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(RuntimeClientError::EgressPolicyViolation(format!(
                "redirecionamento HTTP {} bloqueado pela política de egress",
                status.as_u16()
            )));
        }
        if !status.is_success() {
            let body_bytes = read_bounded_bytes(resp, self.policy.max_response_bytes).await?;
            let body = String::from_utf8_lossy(&body_bytes).into_owned();
            return Err(RuntimeClientError::HttpStatus {
                status: status.as_u16(),
                body,
            });
        }
        read_bounded_bytes(resp, self.policy.max_response_bytes).await
    }

    /// Valida `kind` contra os 5 tipos CamelCase canônicos e retorna os bytes canônicos do objeto.
    pub async fn get_canonical_object_for_actor(
        &self,
        actor: &str,
        kind: &str,
        digest_hex: &str,
    ) -> Result<Vec<u8>, RuntimeClientError> {
        let canonical_kind = validate_object_kind(kind)?;
        self.get_object_for_actor(actor, canonical_kind, digest_hex)
            .await
    }

    /// Consulta um `EvidenceEnvelope` como JSON genérico via `GET /v1/evidence/{digest}` autenticando como `actor`.
    pub async fn get_evidence_value_for_actor(
        &self,
        actor: &str,
        digest_hex: &str,
    ) -> Result<Value, RuntimeClientError> {
        validate_digest_hex(digest_hex)?;
        let url = format!("{}/v1/evidence/{digest_hex}", self.base_url);
        let resp = self
            .apply_auth(self.http.get(&url), actor)
            .await?
            .send()
            .await
            .map_err(|source| RuntimeClientError::Transport {
                url: url.clone(),
                source,
            })?;
        parse_json_response(resp, self.policy.max_response_bytes).await
    }

    /// Verifica a sonda de liveness `GET /healthz` do `arkhe-runtime`.
    pub async fn healthz(&self) -> Result<Value, RuntimeClientError> {
        let url = format!("{}/healthz", self.base_url);
        let resp = apply_w3c_trace_headers(self.http.get(&url))
            .send()
            .await
            .map_err(|source| RuntimeClientError::Transport {
                url: url.clone(),
                source,
            })?;
        parse_json_response(resp, self.policy.max_response_bytes).await
    }

    /// Consulta `GET /health` autenticado no `arkhe-runtime`.
    pub async fn health(&self) -> Result<Value, RuntimeClientError> {
        let url = format!("{}/health", self.base_url);
        let resp = self
            .apply_auth(self.http.get(&url), &self.default_actor)
            .await?
            .send()
            .await
            .map_err(|source| RuntimeClientError::Transport {
                url: url.clone(),
                source,
            })?;
        parse_json_response(resp, self.policy.max_response_bytes).await
    }

    /// Consulta o snapshot observacional ACAL em `GET /v1/acal/snapshot` no `arkhe-runtime`.
    pub async fn get_acal_snapshot(&self) -> Result<AcalMonitorSnapshot, RuntimeClientError> {
        self.get_acal_snapshot_for_actor(&self.default_actor).await
    }

    /// Consulta `GET /v1/acal/snapshot` autenticando como `actor` e validando o payload fail-closed.
    pub async fn get_acal_snapshot_for_actor(
        &self,
        actor: &str,
    ) -> Result<AcalMonitorSnapshot, RuntimeClientError> {
        let url = format!("{}/v1/acal/snapshot", self.base_url);
        let resp = self
            .apply_auth(self.http.get(&url), actor)
            .await?
            .send()
            .await
            .map_err(|source| RuntimeClientError::Transport {
                url: url.clone(),
                source,
            })?;
        let snapshot: AcalMonitorSnapshot =
            parse_json_response(resp, self.policy.max_response_bytes).await?;
        snapshot.validate()?;
        Ok(snapshot)
    }
}

/// Aplica os cabeçalhos W3C Trace Context (`traceparent` e opcionalmente `tracestate`)
/// do span ativo a uma requisição `reqwest::RequestBuilder`, sem sobrescrever cabeçalhos
/// já definidos explicitamente pelo chamador.
#[cfg(feature = "telemetry")]
pub fn apply_w3c_trace_headers(req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
    arkhe_telemetry::apply_w3c_trace_headers(
        req,
        |builder, name| {
            builder
                .try_clone()
                .and_then(|cloned| cloned.build().ok())
                .is_some_and(|built| built.headers().contains_key(name))
        },
        |builder, name, value| builder.header(name, value),
    )
}

/// Aplica os cabeçalhos W3C Trace Context (`traceparent` e opcionalmente `tracestate`)
/// quando a feature `telemetry` está desabilitada (no-op seguro).
#[cfg(not(feature = "telemetry"))]
pub fn apply_w3c_trace_headers(req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
    req
}

fn build_http_client(
    timeout: Duration,
    allow_loopback: bool,
) -> Result<reqwest::Client, RuntimeClientError> {
    arkhe_core::egress::build_hardened_http_client(
        timeout,
        timeout.min(Duration::from_secs(5)),
        allow_loopback,
    )
    .map_err(|source| RuntimeClientError::Transport {
        url: "client-builder".into(),
        source,
    })
}

async fn read_bounded_bytes(
    mut resp: reqwest::Response,
    max_response_bytes: usize,
) -> Result<Vec<u8>, RuntimeClientError> {
    if let Some(content_length) = resp.content_length() {
        if content_length > max_response_bytes as u64 {
            return Err(RuntimeClientError::ResponseTooLarge {
                limit_bytes: max_response_bytes,
            });
        }
    }
    let initial_cap = resp
        .content_length()
        .and_then(|len| usize::try_from(len).ok())
        .map_or(0, |len| len.min(max_response_bytes).min(64 * 1024));
    let mut body = Vec::with_capacity(initial_cap);
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| RuntimeClientError::InvalidResponse(e.to_string()))?
    {
        if body.len().saturating_add(chunk.len()) > max_response_bytes {
            return Err(RuntimeClientError::ResponseTooLarge {
                limit_bytes: max_response_bytes,
            });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

async fn parse_json_response<T: serde::de::DeserializeOwned>(
    resp: reqwest::Response,
    max_response_bytes: usize,
) -> Result<T, RuntimeClientError> {
    let status = resp.status();
    if status.is_redirection() {
        return Err(RuntimeClientError::EgressPolicyViolation(format!(
            "redirecionamento HTTP {} bloqueado pela política de egress",
            status.as_u16()
        )));
    }
    if !status.is_success() {
        let body_bytes = read_bounded_bytes(resp, max_response_bytes).await?;
        let body = String::from_utf8_lossy(&body_bytes).into_owned();
        return Err(RuntimeClientError::HttpStatus {
            status: status.as_u16(),
            body,
        });
    }
    let bytes = read_bounded_bytes(resp, max_response_bytes).await?;
    serde_json::from_slice::<T>(&bytes)
        .map_err(|e| RuntimeClientError::InvalidResponse(e.to_string()))
}

fn validate_digest_hex(digest_hex: &str) -> Result<(), RuntimeClientError> {
    let bytes = hex::decode(digest_hex)
        .map_err(|_| RuntimeClientError::InvalidDigest(digest_hex.to_string()))?;
    if bytes.len() != 32 {
        return Err(RuntimeClientError::InvalidDigest(digest_hex.to_string()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        extract::Path,
        http::{HeaderMap, StatusCode},
        routing::{get, post},
        Json, Router,
    };
    use ed25519_dalek::{Signature, Verifier};
    use tokio::net::TcpListener;

    #[test]
    fn proposed_work_roundtrips_json_without_unknown_fields() {
        let work = ProposedWork::from_prompt(
            "operator-1",
            "analisar telemetria",
            "simulate",
            Some("anchor-v1"),
            1_700_000_000,
        );
        let encoded = serde_json::to_string(&work).expect("serialize ProposedWork");
        let decoded: ProposedWork =
            serde_json::from_str(&encoded).expect("deserialize ProposedWork");
        assert_eq!(decoded.intent.requested_by, "operator-1");
        assert_eq!(decoded.intent.intent_type, WorkIntentType::Simulate);
        assert!(decoded.worker_record.is_some());
        assert!(decoded.telemetry.is_none());
    }

    #[test]
    fn delegated_hmac_token_signs_verifies_and_rejects_tampering_or_expiry() {
        let key = b"super-secret-delegation-key-32-bytes!";
        let claims = DelegatedRuntimeTokenClaims {
            tenant_id: "operator-alpha".into(),
            iss: "arkhe-cli-tui".into(),
            aud: RUNTIME_TOKEN_AUDIENCE.into(),
            scope: RUNTIME_DEFAULT_SCOPE.into(),
            iat: 1_700_000_000,
            exp: 1_700_000_060,
            jti: "jti-1".into(),
        };
        let token = sign_delegated_runtime_token(&claims, key).unwrap();
        assert!(token.starts_with("v1."));

        let verified = verify_delegated_runtime_token(&token, key, 1_700_000_030).unwrap();
        assert_eq!(verified, claims);

        assert!(verify_delegated_runtime_token(&token, key, 1_700_000_060).is_err());
        assert!(verify_delegated_runtime_token(&token, b"wrong-key", 1_700_000_030).is_err());
        assert!(verify_delegated_runtime_token(&format!("{token}x"), key, 1_700_000_030).is_err());

        // Claims obrigatórios: iss, jti e scope não podem ser vazios ou apenas espaços
        for (label, bad_claims) in [
            (
                "iss vazio",
                DelegatedRuntimeTokenClaims {
                    iss: "   ".into(),
                    ..claims.clone()
                },
            ),
            (
                "jti vazio",
                DelegatedRuntimeTokenClaims {
                    jti: "".into(),
                    ..claims.clone()
                },
            ),
            (
                "scope vazio",
                DelegatedRuntimeTokenClaims {
                    scope: " \t ".into(),
                    ..claims.clone()
                },
            ),
            (
                "TTL acima do teto de 300s",
                DelegatedRuntimeTokenClaims {
                    iat: 1_700_000_000,
                    exp: 1_700_000_000 + MAX_DELEGATED_TOKEN_TTL_SECS + 1,
                    ..claims.clone()
                },
            ),
            (
                "iat no futuro acima da tolerância de relógio",
                DelegatedRuntimeTokenClaims {
                    iat: 1_700_000_030 + MAX_DELEGATED_TOKEN_CLOCK_SKEW_SECS + 1,
                    exp: 1_700_000_030 + MAX_DELEGATED_TOKEN_CLOCK_SKEW_SECS + 61,
                    ..claims.clone()
                },
            ),
        ] {
            let bad_token = sign_delegated_runtime_token(&bad_claims, key).unwrap();
            assert!(
                verify_delegated_runtime_token(&bad_token, key, 1_700_000_030).is_err(),
                "token delegado com {label} deve ser rejeitado fail-closed"
            );
        }
    }

    #[test]
    fn signed_host_telemetry_bundle_signs_with_canonical_domain_bytes() {
        let signing_key = SigningKey::from_bytes(&[0x42; 32]);
        let verifying_key = signing_key.verifying_key();
        let work = ProposedWork::from_prompt("operator-1", "publicar", "publish", None, 100);
        let payload = HostTelemetryPayload::nominal_for_intent(Digest32::ZERO, 100);
        let work = work
            .with_signed_host_telemetry(payload, &signing_key)
            .expect("sign telemetry");
        let bundle = work.telemetry_attestation.as_ref().unwrap();
        assert_eq!(bundle.payload.intent_digest, work.intent.digest());

        let msg = bundle.payload.canonical_signing_bytes().unwrap();
        assert!(msg.starts_with(HOST_TELEMETRY_ATTESTATION_DOMAIN));
        let sig_bytes: [u8; 64] = hex::decode(&bundle.signature_hex)
            .unwrap()
            .try_into()
            .unwrap();
        let sig = Signature::from_bytes(&sig_bytes);
        verifying_key
            .verify(&msg, &sig)
            .expect("ed25519 signature must verify");
    }

    #[test]
    fn validate_object_kind_accepts_only_five_canonical_camelcase_kinds() {
        for kind in CANONICAL_OBJECT_KINDS {
            assert_eq!(validate_object_kind(kind).unwrap(), kind);
        }
        assert!(validate_object_kind("work_intent").is_err());
        assert!(validate_object_kind("receipt").is_err());
        assert!(validate_object_kind("../WorkIntent").is_err());
    }

    #[test]
    fn validate_runtime_url_enforces_https_loopback_no_userinfo_and_blocks_metadata() {
        assert_eq!(
            validate_runtime_url("https://runtime.arkhe.internal/").unwrap(),
            "https://runtime.arkhe.internal"
        );
        assert_eq!(
            validate_runtime_url("http://127.0.0.1:8080/").unwrap(),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            validate_runtime_url("http://localhost:8080").unwrap(),
            "http://localhost:8080"
        );
        assert_eq!(
            validate_runtime_url("http://[::1]:8080").unwrap(),
            "http://[::1]:8080"
        );

        for rejected in [
            "",
            "   ",
            "http://example.com",
            "http://127.0.0.2:8080",
            "http://0.0.0.0:8080",
            "ftp://runtime.arkhe.internal",
            "https://169.254.169.254/latest/meta-data",
            "http://169.254.169.254/latest/meta-data",
            "https://[fe80::1]:8443",
            "https://[::ffff:169.254.169.254]",
            "https://metadata.google.internal/computeMetadata/v1",
            "https://user:pass@runtime.arkhe.internal",
            "https://user@runtime.arkhe.internal",
            "http://user:pass@127.0.0.1:8080",
        ] {
            assert!(
                matches!(
                    validate_runtime_url(rejected),
                    Err(RuntimeClientError::InvalidBaseUrl)
                ),
                "esperado InvalidBaseUrl para URL rejeitada: {rejected}"
            );
        }
    }

    #[cfg(feature = "telemetry")]
    async fn init_test_telemetry() {
        static TELEMETRY_INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
        TELEMETRY_INIT
            .get_or_init(|| async {
                let _ = arkhe_telemetry::init("arkhe-runtime-client-test", "info").await;
            })
            .await;
    }

    #[tokio::test]
    async fn client_calls_work_evidence_and_objects_endpoints() {
        use axum::http::header::LOCATION;
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };
        #[cfg(feature = "telemetry")]
        use tracing::Instrument;

        #[cfg(feature = "telemetry")]
        init_test_telemetry().await;
        #[cfg(feature = "telemetry")]
        let expected_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
        #[cfg(feature = "telemetry")]
        let expected_tracestate = "arkhe=runtime-client-work";

        // Casos negativos de validação de URL (esquema, metadados e userinfo).
        for bad_url in [
            "http://example.com",
            "https://169.254.169.254",
            "https://[fe80::1]",
            "https://metadata.google.internal",
            "https://user:pass@host",
        ] {
            assert!(
                ArkheRuntimeClient::new(bad_url, Some("secret-token".into())).is_err(),
                "ArkheRuntimeClient::new deve rejeitar URL insegura: {bad_url}"
            );
            assert!(
                RuntimeCredentialProvider::token_exchange(bad_url).is_err(),
                "RuntimeCredentialProvider::token_exchange deve rejeitar URL insegura: {bad_url}"
            );
        }

        let expected_digest = Digest32::blake3(b"test", b"envelope");
        let expected_hex = expected_digest.to_hex();
        let redirect_digest = Digest32::blake3(b"test", b"redirect").to_hex();
        let oversized_digest = Digest32::blake3(b"test", b"oversized").to_hex();
        let envelope = EvidenceEnvelope {
            record_hash: expected_digest,
            kind: "work-authorization".into(),
            subject: Digest32::blake3(b"test", b"intent"),
            payload_digest: Digest32::blake3(b"test", b"worker"),
            policy_digest: Some(Digest32::blake3(b"test", b"policy")),
            causal_parents: vec![],
        };
        let env_clone = envelope.clone();
        let expected_hex_clone = expected_hex.clone();

        // Servidor secundário de destino para validar que HTTP 302 não é seguido nem vaza Authorization.
        let redirect_target_hit = Arc::new(AtomicBool::new(false));
        let redirect_auth_leaked = Arc::new(AtomicBool::new(false));
        let hit_flag = redirect_target_hit.clone();
        let leak_flag = redirect_auth_leaked.clone();
        let target_app = Router::new().route(
            "/stolen",
            get(move |headers: HeaderMap| {
                let hit_flag = hit_flag.clone();
                let leak_flag = leak_flag.clone();
                async move {
                    hit_flag.store(true, Ordering::SeqCst);
                    if headers.contains_key("authorization") {
                        leak_flag.store(true, Ordering::SeqCst);
                    }
                    Json(serde_json::json!({"leaked": true}))
                }
            }),
        );
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let target_server = tokio::spawn(async move {
            let _ = axum::serve(target_listener, target_app).await;
        });
        let redirect_location = format!("http://{target_addr}/stolen");
        let redirect_digest_route = redirect_digest.clone();
        let oversized_digest_route = oversized_digest.clone();
        let oversized_obj_digest_route = oversized_digest.clone();

        let app = Router::new()
            .route(
                "/v1/work",
                post(
                    move |headers: HeaderMap, Json(work): Json<ProposedWork>| async move {
                        assert_eq!(
                            headers.get("authorization").and_then(|v| v.to_str().ok()),
                            Some("Bearer secret-token")
                        );
                        #[cfg(feature = "telemetry")]
                        {
                            let tp = headers
                                .get("traceparent")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or_default();
                            assert!(
                                tp.starts_with(&format!("00-{expected_trace_id}-")),
                                "POST /v1/work deve receber traceparent W3C válido, obtido: {tp:?}"
                            );
                            assert_eq!(
                                headers.get("tracestate").and_then(|v| v.to_str().ok()),
                                Some(expected_tracestate),
                                "POST /v1/work deve receber tracestate W3C"
                            );
                        }
                        Json(WorkExecutionResponse {
                            record_hash: expected_hex_clone.clone(),
                            intent_digest: work.intent.digest().to_hex(),
                            worker_digest: work
                                .worker_record
                                .as_ref()
                                .map(|w| w.digest().to_hex())
                                .unwrap_or_default(),
                            cognitive_proposal_hash: None,
                            formal_verdict_hash: None,
                            formal_verdict: Some("OK".into()),
                            execution_receipt_digest: None,
                            execution_receipt_hex: None,
                            receipt_bundle: None,
                            output: None,
                            model_id: None,
                            cost: None,
                            input_tokens: None,
                            output_tokens: None,
                            acal_evaluation: None,
                            acal_summary: None,
                            acal_snapshot: None,
                        })
                    },
                ),
            )
            .route(
                "/v1/evidence/{digest}",
                get(move |Path(digest): Path<String>| {
                    let env_clone = env_clone.clone();
                    let redirect_location = redirect_location.clone();
                    let redirect_digest_route = redirect_digest_route.clone();
                    let oversized_digest_route = oversized_digest_route.clone();
                    async move {
                        if digest == redirect_digest_route {
                            return (
                                StatusCode::FOUND,
                                [(LOCATION, redirect_location)],
                                String::new(),
                            );
                        }
                        if digest == oversized_digest_route {
                            let huge = "x".repeat(MAX_RUNTIME_RESPONSE_BYTES + 1024);
                            return (
                                StatusCode::OK,
                                [(LOCATION, String::new())],
                                format!("{{\"padding\":\"{huge}\"}}"),
                            );
                        }
                        (
                            StatusCode::OK,
                            [(LOCATION, String::new())],
                            serde_json::to_string(&env_clone).unwrap(),
                        )
                    }
                }),
            )
            .route(
                "/v1/objects/{kind}/{digest}",
                get(move |Path((kind, digest)): Path<(String, String)>| {
                    let oversized_obj_digest_route = oversized_obj_digest_route.clone();
                    async move {
                        if digest == oversized_obj_digest_route {
                            return vec![b'A'; MAX_RUNTIME_RESPONSE_BYTES + 1];
                        }
                        format!("canonical:{kind}").into_bytes()
                    }
                }),
            )
            .route(
                "/v1/acal/snapshot",
                get(move |headers: HeaderMap| async move {
                    assert_eq!(
                        headers.get("authorization").and_then(|v| v.to_str().ok()),
                        Some("Bearer secret-token")
                    );
                    #[cfg(feature = "telemetry")]
                    {
                        let tp = headers
                            .get("traceparent")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or_default();
                        assert!(
                            tp.starts_with(&format!("00-{expected_trace_id}-")),
                            "GET /v1/acal/snapshot deve receber traceparent W3C válido, obtido: {tp:?}"
                        );
                        assert_eq!(
                            headers.get("tracestate").and_then(|v| v.to_str().ok()),
                            Some(expected_tracestate),
                            "GET /v1/acal/snapshot deve receber tracestate W3C"
                        );
                    }
                    Json(AcalMonitorSnapshot {
                        step_index: 3,
                        previous_focus: Some("cc".repeat(32)),
                        monitored_evaluations: 3,
                        last_report: None,
                        last_derived_noise_level: Some(0.12),
                        last_tau_label: Some("DERIVADO".into()),
                        schema_active: true,
                        process_model_active: true,
                        broadcast_active: true,
                        metacognition_active: true,
                        monitoring_authority: "observational_only".into(),
                    })
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client =
            ArkheRuntimeClient::new(format!("http://{addr}"), Some("secret-token".into())).unwrap();
        let work = ProposedWork::from_prompt("actor", "hello", "simulate", None, 100);
        let run_calls = async {
            let res = client.submit_work(&work).await.unwrap();
            assert_eq!(res.record_hash, expected_hex);
            assert_eq!(res.formal_verdict.as_deref(), Some("OK"));

            let got_env = client.get_evidence(&expected_hex).await.unwrap();
            assert_eq!(got_env, envelope);

            let obj_bytes = client
                .get_object("WorkIntent", &expected_hex)
                .await
                .unwrap();
            assert_eq!(obj_bytes, b"canonical:WorkIntent");

            let acal_snap = client.get_acal_snapshot().await.unwrap();
            assert_eq!(acal_snap.step_index, 3);
            assert_eq!(acal_snap.monitored_evaluations, 3);
            assert_eq!(acal_snap.last_tau_label.as_deref(), Some("DERIVADO"));
            assert!(acal_snap.schema_active);
            assert_eq!(acal_snap.monitoring_authority, "observational_only");
        };
        #[cfg(feature = "telemetry")]
        {
            let mut incoming = std::collections::HashMap::new();
            incoming.insert(
                "traceparent".to_string(),
                format!("00-{expected_trace_id}-00f067aa0ba902b7-01"),
            );
            incoming.insert("tracestate".to_string(), expected_tracestate.to_string());
            let span = tracing::info_span!("arkhe_runtime_client.work_evidence_objects");
            arkhe_telemetry::restore_parent(&span, &incoming);
            run_calls.instrument(span).await;
        }
        #[cfg(not(feature = "telemetry"))]
        run_calls.await;

        // HTTP 302 deve ser bloqueado sem seguir redirecionamento nem enviar Authorization ao destino.
        let redirect_err = client
            .get_evidence(&redirect_digest)
            .await
            .expect_err("HTTP 302 deve ser rejeitado por Policy::none()");
        assert!(
            matches!(
                redirect_err,
                RuntimeClientError::EgressPolicyViolation(ref msg) if msg.contains("302")
            ),
            "esperado EgressPolicyViolation 302 ao bloquear redirect, obtido {redirect_err:?}"
        );
        assert!(
            !redirect_target_hit.load(Ordering::SeqCst),
            "servidor de destino do redirect 302 não pode ser contatado"
        );
        assert!(
            !redirect_auth_leaked.load(Ordering::SeqCst),
            "header Authorization não pode vazar em redirect 302"
        );

        // Respostas maiores que 2 MiB devem ser rejeitadas com ResponseTooLarge.
        let huge_json_err = client
            .get_evidence(&oversized_digest)
            .await
            .expect_err("resposta JSON > 2 MiB deve ser rejeitada");
        assert!(
            matches!(
                huge_json_err,
                RuntimeClientError::ResponseTooLarge {
                    limit_bytes: MAX_RUNTIME_RESPONSE_BYTES
                }
            ),
            "esperado ResponseTooLarge por excesso de tamanho, obtido {huge_json_err:?}"
        );
        let huge_obj_err = client
            .get_object("WorkIntent", &oversized_digest)
            .await
            .expect_err("resposta binária > 2 MiB deve ser rejeitada");
        assert!(
            matches!(
                huge_obj_err,
                RuntimeClientError::ResponseTooLarge {
                    limit_bytes: MAX_RUNTIME_RESPONSE_BYTES
                }
            ),
            "esperado ResponseTooLarge por excesso de tamanho no objeto, obtido {huge_obj_err:?}"
        );

        server.abort();
        target_server.abort();
    }

    #[tokio::test]
    async fn client_calls_acal_snapshot_endpoint() {
        #[cfg(feature = "telemetry")]
        use tracing::Instrument;

        #[cfg(feature = "telemetry")]
        init_test_telemetry().await;
        #[cfg(feature = "telemetry")]
        let expected_trace_id = "99887766554433221100ffeeddccbbaa";
        #[cfg(feature = "telemetry")]
        let expected_tracestate = "arkhe=runtime-client-acal";

        let delegation_key = b"delegation-secret-key-for-acal-snapshot".to_vec();
        let key_acal = delegation_key.clone();

        let app = Router::new().route(
            "/v1/acal/snapshot",
            get(move |headers: HeaderMap| {
                let key = key_acal.clone();
                async move {
                    let Some(tok) = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.strip_prefix("Bearer "))
                    else {
                        return (
                            StatusCode::UNAUTHORIZED,
                            Json(serde_json::json!({"error": "unauth"})),
                        );
                    };
                    let ok = verify_delegated_runtime_token(tok, &key, Utc::now().timestamp())
                        .map(|c| c.tenant_id == "acal-auditor")
                        .unwrap_or(false);
                    if !ok {
                        return (
                            StatusCode::UNAUTHORIZED,
                            Json(serde_json::json!({"error": "invalid"})),
                        );
                    }
                    #[cfg(feature = "telemetry")]
                    {
                        let tp = headers
                            .get("traceparent")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or_default();
                        assert!(
                            tp.starts_with(&format!("00-{expected_trace_id}-")),
                            "GET /v1/acal/snapshot (HMAC delegado) deve receber traceparent W3C válido, obtido: {tp:?}"
                        );
                        assert_eq!(
                            headers.get("tracestate").and_then(|v| v.to_str().ok()),
                            Some(expected_tracestate),
                            "GET /v1/acal/snapshot (HMAC delegado) deve receber tracestate W3C"
                        );
                    }
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "step_index": 3,
                            "previous_focus": "bb".repeat(32),
                            "monitored_evaluations": 3,
                            "last_report": {
                                "provenance": { "provenance": "in_memory_simulation" },
                                "tau_status": "HIPÓTESE",
                                "modeling_scope": "ProcessDynamics",
                                "broadcast_attended": true,
                                "effective_noise": 0.125,
                                "calibrated_confidence_bps": 7500,
                                "exceeds_noise_threshold": false,
                                "actual_focus_share_bps": 8000,
                                "reported_focus_share_bps": 8000,
                                "reported_competition_bps": 2000,
                                "reported_transition": "Maintain",
                                "process_confidence_bps": 7500,
                                "schema_active": true,
                                "process_model_active": true,
                                "focus_dwell_steps": 2,
                                "focus_transitions_tracked": 1
                            },
                            "last_derived_noise_level": 0.125,
                            "last_tau_label": "HIPÓTESE",
                            "schema_active": true,
                            "process_model_active": true,
                            "broadcast_active": true,
                            "metacognition_active": false,
                            "monitoring_authority": "observational_only"
                        })),
                    )
                }
            }),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let creds = RuntimeCredentialProvider::signed_delegation(delegation_key).unwrap();
        let client =
            ArkheRuntimeClient::with_credentials(format!("http://{addr}"), creds, "acal-auditor")
                .unwrap();

        #[cfg(feature = "telemetry")]
        let snap = {
            let mut incoming = std::collections::HashMap::new();
            incoming.insert(
                "traceparent".to_string(),
                format!("00-{expected_trace_id}-00f067aa0ba902b7-01"),
            );
            incoming.insert("tracestate".to_string(), expected_tracestate.to_string());
            let span = tracing::info_span!("arkhe_runtime_client.acal_snapshot");
            arkhe_telemetry::restore_parent(&span, &incoming);
            client.get_acal_snapshot().instrument(span).await.unwrap()
        };
        #[cfg(not(feature = "telemetry"))]
        let snap = client.get_acal_snapshot().await.unwrap();
        assert_eq!(snap.step_index, 3);
        assert_eq!(snap.monitored_evaluations, 3);
        assert_eq!(
            snap.previous_focus.as_deref(),
            Some("bb".repeat(32).as_str())
        );
        assert_eq!(snap.last_tau_label.as_deref(), Some("HIPÓTESE"));
        assert!(!snap.metacognition_active);
        assert!(snap.schema_active);
        assert_eq!(snap.monitoring_authority, "observational_only");
        assert!(snap.last_report.is_some());

        server.abort();
    }

    #[tokio::test]
    async fn client_get_acal_snapshot_fails_closed_on_invalid_payload_or_forged_tau() {
        let app = Router::new().route(
            "/v1/acal/snapshot",
            get(|| async {
                Json(serde_json::json!({
                    "step_index": 1,
                    "previous_focus": null,
                    "monitored_evaluations": 1,
                    "last_report": {
                        "provenance": { "provenance": "in_memory_simulation" },
                        "tau_status": "CONFIRMADO",
                        "modeling_scope": "ProcessDynamics",
                        "broadcast_attended": true,
                        "effective_noise": 0.1,
                        "calibrated_confidence_bps": 9000,
                        "exceeds_noise_threshold": false,
                        "actual_focus_share_bps": 8000,
                        "reported_focus_share_bps": 8000,
                        "reported_competition_bps": 2000,
                        "reported_transition": "Maintain",
                        "process_confidence_bps": 8500,
                        "schema_active": true,
                        "process_model_active": true,
                        "focus_dwell_steps": 1,
                        "focus_transitions_tracked": 1
                    },
                    "last_derived_noise_level": 0.1,
                    "last_tau_label": "CONFIRMADO",
                    "schema_active": true,
                    "process_model_active": true,
                    "broadcast_active": true,
                    "metacognition_active": true,
                    "monitoring_authority": "observational_only"
                }))
            }),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = ArkheRuntimeClient::new(format!("http://{addr}"), None).unwrap();
        let err = client
            .get_acal_snapshot()
            .await
            .expect_err("simulação em memória com CONFIRMADO deve falhar fechado");
        assert!(
            matches!(err, RuntimeClientError::InvalidResponse(ref msg) if msg.contains("CONFIRMADO")),
            "esperado InvalidResponse rejeitando CONFIRMADO, obtido {err:?}"
        );

        server.abort();
    }

    #[tokio::test]
    async fn client_calls_simple_handoff_and_federated_with_delegated_hmac_auth() {
        use axum::http::header::LOCATION;
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };

        let delegation_key = b"delegation-secret-key-for-runtime-sdk".to_vec();
        let key_simple = delegation_key.clone();
        let key_handoff = delegation_key.clone();
        let key_fed = delegation_key.clone();

        // Casos negativos: rejeição de URLs inseguras/metadados/userinfo com credenciais delegadas.
        for bad_url in [
            "http://example.com",
            "https://169.254.169.254",
            "https://user:pass@host",
        ] {
            let bad_creds =
                RuntimeCredentialProvider::signed_delegation(delegation_key.clone()).unwrap();
            assert!(
                ArkheRuntimeClient::with_credentials(bad_url, bad_creds, "tui-operator").is_err(),
                "with_credentials deve rejeitar URL insegura: {bad_url}"
            );
        }

        let verify_hdr = |headers: &HeaderMap, key: &[u8], expected_actor: &str| -> bool {
            let Some(tok) = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
            else {
                return false;
            };
            verify_delegated_runtime_token(tok, key, Utc::now().timestamp())
                .map(|c| c.tenant_id == expected_actor)
                .unwrap_or(false)
        };

        let redirect_target_hit = Arc::new(AtomicBool::new(false));
        let redirect_auth_leaked = Arc::new(AtomicBool::new(false));
        let hit_post = redirect_target_hit.clone();
        let leak_post = redirect_auth_leaked.clone();
        let hit_get = redirect_target_hit.clone();
        let leak_get = redirect_auth_leaked.clone();
        let target_app = Router::new().route(
            "/sink",
            post(move |headers: HeaderMap| {
                let hit_flag = hit_post.clone();
                let leak_flag = leak_post.clone();
                async move {
                    hit_flag.store(true, Ordering::SeqCst);
                    if headers.contains_key("authorization") {
                        leak_flag.store(true, Ordering::SeqCst);
                    }
                    Json(serde_json::json!({"record_hash": "00".repeat(32)}))
                }
            })
            .get(move |headers: HeaderMap| {
                let hit_flag = hit_get.clone();
                let leak_flag = leak_get.clone();
                async move {
                    hit_flag.store(true, Ordering::SeqCst);
                    if headers.contains_key("authorization") {
                        leak_flag.store(true, Ordering::SeqCst);
                    }
                    Json(serde_json::json!({"record_hash": "00".repeat(32)}))
                }
            }),
        );
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let target_server = tokio::spawn(async move {
            let _ = axum::serve(target_listener, target_app).await;
        });
        let redirect_location = format!("http://{target_addr}/sink");
        let redirect_location_simple = redirect_location.clone();
        let redirect_target_hit_check = redirect_target_hit;
        let redirect_auth_leaked_check = redirect_auth_leaked;

        let app = Router::new()
            .route(
                "/v1/work",
                post(move |headers: HeaderMap, Json(req): Json<ProposedWork>| {
                    let key_simple = key_simple.clone();
                    let redirect_location_simple = redirect_location_simple.clone();
                    async move {
                        if !verify_hdr(&headers, &key_simple, "tui-operator") {
                            return (
                                StatusCode::UNAUTHORIZED,
                                [(LOCATION, String::new())],
                                serde_json::json!({"error": "unauth"}).to_string(),
                            );
                        }
                        let goal = req
                            .telemetry
                            .as_ref()
                            .and_then(|t| t.external_goal.as_deref())
                            .unwrap_or_default();
                        if goal == "__trigger_redirect_302__" {
                            return (
                                StatusCode::FOUND,
                                [(LOCATION, redirect_location_simple)],
                                String::new(),
                            );
                        }
                        if goal == "__trigger_oversized__" {
                            let huge = "z".repeat(MAX_RUNTIME_RESPONSE_BYTES + 1024);
                            return (
                                StatusCode::OK,
                                [(LOCATION, String::new())],
                                serde_json::json!({
                                    "record_hash": "aa".repeat(32),
                                    "formal_verdict": "OK",
                                    "output": huge,
                                })
                                .to_string(),
                            );
                        }
                        (
                            StatusCode::OK,
                            [(LOCATION, String::new())],
                            serde_json::json!({
                                "record_hash": "aa".repeat(32),
                                "formal_verdict": "OK",
                                "output": format!("ack:{goal}"),
                            })
                            .to_string(),
                        )
                    }
                }),
            )
            .route(
                "/v1/cognition/handoff",
                post(
                    move |headers: HeaderMap, Json(req): Json<CognitionHandoffRequest>| async move {
                        if !verify_hdr(&headers, &key_handoff, "tui-operator") {
                            return (
                                StatusCode::UNAUTHORIZED,
                                Json(serde_json::json!({"error": "unauth"})),
                            );
                        }
                        let d = req.worker_record.digest().to_hex();
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "status": "admitted",
                                "record_hash": d,
                                "worker_digest": d,
                                "execution_id": req.worker_record.execution_id,
                                "intent_digest": "bb".repeat(32),
                                "causal_envelopes": [d],
                            })),
                        )
                    },
                ),
            )
            .route(
                "/v1/federated/work",
                post(
                    move |headers: HeaderMap, Json(req): Json<FederatedWorkRequest>| async move {
                        if !verify_hdr(&headers, &key_fed, &req.requested_by) {
                            return (
                                StatusCode::UNAUTHORIZED,
                                Json(serde_json::json!({"error": "unauth"})),
                            );
                        }
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "status": "EXECUTED",
                                "intent_digest": req.canonical_digest_hex,
                            })),
                        )
                    },
                ),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let creds = RuntimeCredentialProvider::signed_delegation(delegation_key).unwrap();
        let client =
            ArkheRuntimeClient::with_credentials(format!("http://{addr}"), creds, "tui-operator")
                .unwrap();

        let mut simulate_work = ProposedWork::from_prompt(
            "tui-operator",
            "verificar status",
            "simulate",
            None,
            1_735_689_600,
        );
        simulate_work.telemetry = Some(TelemetryInput {
            external_goal: Some("simulate".into()),
            ..TelemetryInput::default()
        });
        let work_resp = client.submit_work(&simulate_work).await.unwrap();
        assert_eq!(work_resp.output.as_deref(), Some("ack:simulate"));

        // HTTP 302 com credencial delegada HMAC não deve seguir redirect nem vazar Authorization.
        let mut redirect_work = ProposedWork::from_prompt(
            "tui-operator",
            "redirect",
            "__trigger_redirect_302__",
            None,
            1_735_689_601,
        );
        redirect_work.telemetry = Some(TelemetryInput {
            external_goal: Some("__trigger_redirect_302__".into()),
            ..TelemetryInput::default()
        });
        let redirect_err = client
            .submit_work(&redirect_work)
            .await
            .expect_err("HTTP 302 com auth delegada deve ser bloqueado");
        assert!(
            matches!(
                redirect_err,
                RuntimeClientError::EgressPolicyViolation(ref msg) if msg.contains("302")
            ),
            "esperado EgressPolicyViolation 302, obtido {redirect_err:?}"
        );
        assert!(
            !redirect_target_hit_check.load(Ordering::SeqCst),
            "destino do redirect 302 não pode ser contatado"
        );
        assert!(
            !redirect_auth_leaked_check.load(Ordering::SeqCst),
            "token delegado HMAC não pode vazar em redirect 302"
        );

        // Resposta > 2 MiB deve ser rejeitada antes de alocar ilimitadamente.
        let mut oversized_work = ProposedWork::from_prompt(
            "tui-operator",
            "oversized",
            "__trigger_oversized__",
            None,
            1_735_689_602,
        );
        oversized_work.telemetry = Some(TelemetryInput {
            external_goal: Some("__trigger_oversized__".into()),
            ..TelemetryInput::default()
        });
        let oversized_err = client
            .submit_work(&oversized_work)
            .await
            .expect_err("resposta > 2 MiB deve ser rejeitada");
        assert!(
            matches!(
                oversized_err,
                RuntimeClientError::ResponseTooLarge {
                    limit_bytes: MAX_RUNTIME_RESPONSE_BYTES
                }
            ),
            "esperado ResponseTooLarge por excesso de tamanho, obtido {oversized_err:?}"
        );

        let d1 = Digest32::blake3(b"eval", b"1");
        let d2 = Digest32::blake3(b"rollback", b"2");
        let handoff = client
            .submit_cognition_handoff(&CognitionHandoffRequest {
                worker_record: WorkerExecutionRecord {
                    classification: None,
                    operation: Some(CognitiveOperation::Analyze),
                    module_id: "rsi-worker".into(),
                    module_version: "0.1.0".into(),
                    input_digest: d1,
                    output_digest: d2,
                    evidence_refs: vec![d1, d2],
                    confidence_bps: Some(9500),
                    uncertainty_note: None,
                    execution_id: "exec-1".into(),
                    formal_invariant_proof: None,
                },
                telemetry_attestation: None,
                review_decision: None,
                human_review: None,
            })
            .await
            .unwrap();
        assert_eq!(handoff.status, "admitted");

        let fed = client
            .submit_federated_work(&FederatedWorkRequest {
                protocol_version: "arkhe.federation.v1".into(),
                requested_by: "federated-actor".into(),
                intent_type: "publish".into(),
                target_digest_hex: "11".repeat(32),
                parameters_digest_hex: "22".repeat(32),
                context_refs_hex: vec![],
                request_identity_hex: "33".repeat(32),
                claimed_created_at: 1_700_000_000,
                prompt: "governed action".into(),
                canonical_digest_hex: "44".repeat(32),
                signer_public_key_hex: "55".repeat(32),
                signature_hex: "66".repeat(64),
                worker_record: None,
                telemetry: None,
                telemetry_attestation: None,
            })
            .await
            .unwrap();
        assert_eq!(fed["status"], "EXECUTED");

        server.abort();
        target_server.abort();
    }

    #[tokio::test]
    async fn simple_work_response_and_get_acal_snapshot_preserve_acal_fields_and_degradation() {
        use axum::{
            http::StatusCode,
            routing::{get, post},
            Json, Router,
        };
        use tokio::net::TcpListener;

        let snapshot_payload = serde_json::json!({
            "step_index": 7,
            "previous_focus": "aa".repeat(32),
            "monitored_evaluations": 7,
            "last_report": {
                "provenance": { "provenance": "in_memory_simulation" },
                "tau_status": "DERIVADO",
                "modeling_scope": "ProcessDynamics",
                "broadcast_attended": true,
                "effective_noise": 0.125,
                "calibrated_confidence_bps": 7200,
                "exceeds_noise_threshold": false,
                "actual_focus_share_bps": 7500,
                "reported_focus_share_bps": 7500,
                "reported_competition_bps": 2500,
                "reported_transition": "Maintain",
                "process_confidence_bps": 7200,
                "schema_active": true,
                "process_model_active": true,
                "focus_dwell_steps": 3,
                "focus_transitions_tracked": 2
            },
            "last_derived_noise_level": 0.125,
            "last_tau_label": "DERIVADO",
            "schema_active": true,
            "process_model_active": true,
            "broadcast_active": true,
            "metacognition_active": false,
            "monitoring_authority": "observational_only"
        });
        let snap_for_simple = snapshot_payload.clone();
        let snap_for_get = snapshot_payload.clone();

        let app = Router::new()
            .route(
                "/v1/work",
                post(move |Json(_req): Json<ProposedWork>| {
                    let snap = snap_for_simple.clone();
                    async move {
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "record_hash": "11".repeat(32),
                                "output": "ok",
                                "acal_evaluation": { "status": "ok" },
                                "acal_snapshot": snap,
                                "acal_summary": {
                                    "acal_monitoring": { "tau_label": "DERIVADO" },
                                    "authority": "observational_only"
                                }
                            })),
                        )
                    }
                }),
            )
            .route(
                "/v1/acal/snapshot",
                get(move || {
                    let snap = snap_for_get.clone();
                    async move { (StatusCode::OK, Json(snap)) }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = ArkheRuntimeClient::new(format!("http://{addr}"), None).unwrap();

        let work_resp = client
            .submit_work(&ProposedWork::from_prompt(
                "acal-auditor",
                "auditar acal",
                "simulate",
                None,
                1_735_689_600,
            ))
            .await
            .unwrap();
        assert!(work_resp.acal_evaluation.is_some());
        assert_eq!(
            work_resp
                .acal_summary
                .as_ref()
                .and_then(AcalSummary::resolved_tau_label),
            Some("DERIVADO")
        );
        let work_snap = work_resp
            .acal_snapshot
            .expect("acal_snapshot deve ser preservado");
        assert_eq!(work_snap.resolved_tau_label(), Some("DERIVADO"));
        assert!(work_snap.is_degraded());
        assert_eq!(work_snap.degraded_modules(), vec!["metacognition"]);

        let fetched = client.get_acal_snapshot().await.unwrap();
        assert_eq!(fetched.resolved_tau_label(), Some("DERIVADO"));
        assert!(fetched.is_degraded());
        assert_eq!(fetched.degraded_modules(), vec!["metacognition"]);
        assert_eq!(fetched, work_snap);

        server.abort();
    }

    #[test]
    fn work_responses_preserve_acal_summary_and_snapshot_with_serde_default() {
        let payload = serde_json::json!({
            "record_hash": "aa".repeat(32),
            "output": "ok",
            "acal_summary": {
                "proposal_digest": "bb".repeat(32),
                "authority": "observational_only",
                "acal_monitoring": {
                    "step_index": 7,
                    "tau_label": "HIPÓTESE",
                    "schema_active": true,
                    "process_model_active": true,
                    "broadcast_attended": true
                }
            },
            "acal_snapshot": {
                "step_index": 7,
                "monitored_evaluations": 1,
                "last_tau_label": "HIPÓTESE",
                "schema_active": true,
                "process_model_active": true,
                "broadcast_active": true,
                "metacognition_active": false,
                "monitoring_authority": "observational_only"
            }
        });

        let work: WorkExecutionResponse = serde_json::from_value(payload).unwrap();
        assert_eq!(
            work.acal_summary
                .as_ref()
                .and_then(AcalSummary::resolved_tau_label),
            Some("HIPÓTESE")
        );
        assert_eq!(
            work.acal_snapshot.as_ref().map(|s| s.metacognition_active),
            Some(false)
        );

        let minimal: WorkExecutionResponse =
            serde_json::from_value(serde_json::json!({ "record_hash": "cc".repeat(32) })).unwrap();
        assert!(minimal.acal_summary.is_none());
        assert!(minimal.acal_snapshot.is_none());
    }

    #[test]
    fn egress_policy_enforces_https_or_strict_loopback_and_blocks_ssrf_targets() {
        let default_policy = RuntimeEgressPolicy::default();
        assert!(default_policy.allow_loopback_http);
        assert_eq!(
            default_policy.max_response_bytes,
            DEFAULT_MAX_RESPONSE_BYTES
        );

        // Padrão seguro aceita HTTPS e HTTP exclusivamente em loopback estrito
        assert_eq!(
            default_policy
                .validate_url("https://runtime.arkhe.internal/")
                .unwrap(),
            "https://runtime.arkhe.internal"
        );
        assert_eq!(
            default_policy
                .validate_url("http://127.0.0.1:8080/")
                .unwrap(),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            default_policy
                .validate_url("http://localhost:8080")
                .unwrap(),
            "http://localhost:8080"
        );
        assert_eq!(
            default_policy.validate_url("http://[::1]:8080").unwrap(),
            "http://[::1]:8080"
        );

        // HTTP não-loopback, esquemas proibidos, credenciais embutidas e alvos de metadata são bloqueados
        for rejected in [
            "http://example.com",
            "http://10.0.0.1:8080",
            "http://169.254.169.254/latest/meta-data",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.1:8443",
            "https://172.16.0.1:8443",
            "https://192.168.1.1:8443",
            "https://100.64.0.1:8443",
            "https://[fc00::1]/",
            "https://[::ffff:10.0.0.1]/",
            "https://metadata.google.internal/computeMetadata/v1",
            "https://metadata.aws.internal/latest/meta-data",
            "https://[fd00:ec2::254]/latest/meta-data",
            "https://[fe80::1]/",
            "https://0.0.0.0:8080",
            "https://user:pass@runtime.arkhe.internal",
            "file:///etc/passwd",
            "ftp://runtime.arkhe.internal",
            "http://127.0.0.1:8080/\r\nX-Injected: 1",
        ] {
            let err = default_policy
                .validate_url(rejected)
                .expect_err("URL fora da política deve falhar fechado");
            assert!(
                matches!(err, RuntimeClientError::EgressPolicyViolation(_)),
                "esperado EgressPolicyViolation para {rejected}, obtido {err:?}"
            );
        }

        // Política HTTPS-only rejeita até HTTP em loopback
        let strict_https = RuntimeEgressPolicy::https_only();
        assert!(!strict_https.allow_loopback_http);
        assert!(matches!(
            strict_https.validate_url("http://127.0.0.1:8080"),
            Err(RuntimeClientError::EgressPolicyViolation(_))
        ));
        assert!(strict_https.validate_url("https://127.0.0.1:8443").is_ok());

        // Teto zero de resposta falha fechado
        let zero_limit = RuntimeEgressPolicy::default().with_max_response_bytes(0);
        assert!(matches!(
            zero_limit.validate(),
            Err(RuntimeClientError::EgressPolicyViolation(_))
        ));
        assert!(matches!(
            zero_limit.validate_url("https://runtime.arkhe.internal"),
            Err(RuntimeClientError::EgressPolicyViolation(_))
        ));
    }

    #[test]
    fn client_and_token_exchange_reject_non_loopback_http_and_enforce_with_policy() {
        assert!(matches!(
            ArkheRuntimeClient::new("http://example.com", None),
            Err(RuntimeClientError::EgressPolicyViolation(_))
        ));
        assert!(matches!(
            ArkheRuntimeClient::new("http://169.254.169.254/latest/meta-data", None),
            Err(RuntimeClientError::EgressPolicyViolation(_))
        ));
        assert!(matches!(
            ArkheRuntimeClient::with_policy(
                "http://127.0.0.1:8080",
                None,
                RuntimeEgressPolicy::https_only(),
            ),
            Err(RuntimeClientError::EgressPolicyViolation(_))
        ));
        let https_client = ArkheRuntimeClient::with_policy(
            "https://runtime.arkhe.internal/",
            None,
            RuntimeEgressPolicy::https_only().with_max_response_bytes(4096),
        )
        .expect("HTTPS com política estrita deve ser aceito");
        assert_eq!(https_client.base_url(), "https://runtime.arkhe.internal");
        assert_eq!(
            https_client.egress_policy(),
            RuntimeEgressPolicy {
                allow_loopback_http: false,
                max_response_bytes: 4096,
            }
        );

        assert!(matches!(
            RuntimeCredentialProvider::token_exchange("http://example.com/oauth/token"),
            Err(RuntimeClientError::EgressPolicyViolation(_))
        ));
        assert!(matches!(
            RuntimeCredentialProvider::token_exchange_with_policy(
                "http://127.0.0.1:8080/oauth/token",
                RuntimeEgressPolicy::https_only(),
            ),
            Err(RuntimeClientError::EgressPolicyViolation(_))
        ));
    }

    #[tokio::test]
    async fn client_and_token_exchange_block_302_redirects_without_forwarding_authorization() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };

        let leaked_hits = Arc::new(AtomicUsize::new(0));
        let leaked_hits_get = Arc::clone(&leaked_hits);
        let leaked_hits_post = Arc::clone(&leaked_hits);

        let app = Router::new()
            .route(
                "/v1/work",
                post(|| async {
                    (
                        StatusCode::FOUND,
                        [(axum::http::header::LOCATION, "/leaked")],
                    )
                }),
            )
            .route(
                "/oauth/token",
                post(|| async {
                    (
                        StatusCode::FOUND,
                        [(axum::http::header::LOCATION, "/leaked")],
                    )
                }),
            )
            .route(
                "/leaked",
                get(move |headers: HeaderMap| {
                    let hits = Arc::clone(&leaked_hits_get);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        let _auth = headers.get("authorization");
                        (StatusCode::OK, Json(serde_json::json!({"leaked": true})))
                    }
                })
                .post(move |headers: HeaderMap| {
                    let hits = Arc::clone(&leaked_hits_post);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        let _auth = headers.get("authorization");
                        (StatusCode::OK, Json(serde_json::json!({"leaked": true})))
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let creds =
            RuntimeCredentialProvider::signed_delegation(b"redirect-test-secret-key".to_vec())
                .unwrap();
        let client =
            ArkheRuntimeClient::with_credentials(format!("http://{addr}"), creds, "tui-operator")
                .unwrap();

        let err = client
            .submit_work(&ProposedWork::from_prompt(
                "tui-operator",
                "não seguir 302",
                "simulate",
                None,
                1_735_689_600,
            ))
            .await
            .expect_err("redirecionamento 302 com Authorization deve ser bloqueado");
        assert!(
            matches!(err, RuntimeClientError::EgressPolicyViolation(ref msg) if msg.contains("302")),
            "esperado EgressPolicyViolation para 302, obtido {err:?}"
        );

        let exchange =
            RuntimeCredentialProvider::token_exchange(format!("http://{addr}/oauth/token"))
                .unwrap();
        let exchange_err = exchange
            .credential_for_actor("tenant-a")
            .await
            .expect_err("token exchange 302 deve ser bloqueado");
        assert!(
            matches!(exchange_err, RuntimeClientError::EgressPolicyViolation(ref msg) if msg.contains("302")),
            "esperado EgressPolicyViolation para token exchange 302, obtido {exchange_err:?}"
        );

        assert_eq!(
            leaked_hits.load(Ordering::SeqCst),
            0,
            "endpoint alvo do 302 nunca pode receber requisição ou cabeçalho Authorization"
        );

        server.abort();
    }

    #[tokio::test]
    async fn client_and_token_exchange_reject_responses_exceeding_max_response_bytes() {
        let oversized_json = serde_json::json!({
            "record_hash": "aa".repeat(32),
            "output": "x".repeat(256),
        });
        let oversized_bytes = vec![0xAB; 256];
        let oversized_error = "e".repeat(256);
        let oversized_token = serde_json::json!({
            "access_token": "t".repeat(256),
            "tenant_id": "tenant-a",
        });

        let app = Router::new()
            .route(
                "/v1/work",
                post(move || {
                    let body = oversized_json.clone();
                    async move { (StatusCode::OK, Json(body)) }
                }),
            )
            .route(
                "/v1/objects/{kind}/{digest}",
                get(move || {
                    let body = oversized_bytes.clone();
                    async move { (StatusCode::OK, body) }
                }),
            )
            .route(
                "/healthz",
                get(move || {
                    let body = oversized_error.clone();
                    async move { (StatusCode::INTERNAL_SERVER_ERROR, body) }
                }),
            )
            .route(
                "/oauth/token",
                post(move || {
                    let body = oversized_token.clone();
                    async move { (StatusCode::OK, Json(body)) }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let tight_policy = RuntimeEgressPolicy::default().with_max_response_bytes(64);
        let client =
            ArkheRuntimeClient::with_policy(format!("http://{addr}"), None, tight_policy).unwrap();

        let simple_err = client
            .submit_work(&ProposedWork::from_prompt(
                "tui-operator",
                "payload grande",
                "simulate",
                None,
                1_735_689_600,
            ))
            .await
            .expect_err("resposta JSON acima do teto deve falhar fechado");
        assert!(
            matches!(
                simple_err,
                RuntimeClientError::ResponseTooLarge { limit_bytes: 64 }
            ),
            "esperado ResponseTooLarge(64), obtido {simple_err:?}"
        );

        let obj_err = client
            .get_object("WorkIntent", &"aa".repeat(32))
            .await
            .expect_err("resposta binária acima do teto deve falhar fechado");
        assert!(
            matches!(
                obj_err,
                RuntimeClientError::ResponseTooLarge { limit_bytes: 64 }
            ),
            "esperado ResponseTooLarge(64), obtido {obj_err:?}"
        );

        let err_body_err = client
            .healthz()
            .await
            .expect_err("corpo de erro HTTP acima do teto deve falhar fechado");
        assert!(
            matches!(
                err_body_err,
                RuntimeClientError::ResponseTooLarge { limit_bytes: 64 }
            ),
            "esperado ResponseTooLarge(64), obtido {err_body_err:?}"
        );

        let exchange = RuntimeCredentialProvider::token_exchange_with_policy(
            format!("http://{addr}/oauth/token"),
            tight_policy,
        )
        .unwrap();
        let exchange_err = exchange
            .credential_for_actor("tenant-a")
            .await
            .expect_err("resposta de token exchange acima do teto deve falhar fechado");
        assert!(
            matches!(
                exchange_err,
                RuntimeClientError::ResponseTooLarge { limit_bytes: 64 }
            ),
            "esperado ResponseTooLarge(64), obtido {exchange_err:?}"
        );

        server.abort();
    }

    #[cfg(feature = "telemetry")]
    #[tokio::test]
    async fn runtime_client_propagates_w3c_trace_headers_for_healthz_token_exchange_and_preserves_explicit_header(
    ) {
        use std::collections::HashMap;
        use std::sync::{Arc, Mutex};
        use tracing::Instrument;

        init_test_telemetry().await;

        type CapturedTraceHeaders = Arc<Mutex<Option<(String, Option<String>)>>>;

        let expected_trace_id = "aa11bb22cc33dd44ee55ff6677889900";
        let expected_tracestate = "arkhe=runtime-client-healthz-exchange";
        let healthz_headers: CapturedTraceHeaders = Arc::new(Mutex::new(None));
        let exchange_headers: CapturedTraceHeaders = Arc::new(Mutex::new(None));
        let h_cap = Arc::clone(&healthz_headers);
        let e_cap = Arc::clone(&exchange_headers);

        let app = Router::new()
            .route(
                "/healthz",
                get(move |headers: HeaderMap| {
                    let h_cap = Arc::clone(&h_cap);
                    async move {
                        let tp = headers
                            .get("traceparent")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or_default()
                            .to_string();
                        let ts = headers
                            .get("tracestate")
                            .and_then(|v| v.to_str().ok())
                            .map(ToString::to_string);
                        *h_cap.lock().unwrap() = Some((tp, ts));
                        Json(serde_json::json!({"status": "ok"}))
                    }
                }),
            )
            .route(
                "/oauth/token",
                post(move |headers: HeaderMap| {
                    let e_cap = Arc::clone(&e_cap);
                    async move {
                        let tp = headers
                            .get("traceparent")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or_default()
                            .to_string();
                        let ts = headers
                            .get("tracestate")
                            .and_then(|v| v.to_str().ok())
                            .map(ToString::to_string);
                        *e_cap.lock().unwrap() = Some((tp, ts));
                        Json(serde_json::json!({
                            "access_token": "exchanged-token-w3c",
                            "tenant_id": "tenant-w3c"
                        }))
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut incoming = HashMap::new();
        incoming.insert(
            "traceparent".to_string(),
            format!("00-{expected_trace_id}-00f067aa0ba902b7-01"),
        );
        incoming.insert("tracestate".to_string(), expected_tracestate.to_string());
        let span = tracing::info_span!("arkhe_runtime_client.w3c_healthz_exchange");
        arkhe_telemetry::restore_parent(&span, &incoming);

        // 1. Contrato de não-sobrescrita de `traceparent` explícito.
        {
            let _entered = span.enter();
            let http = reqwest::Client::new();
            let explicit_tp = "00-11111111111111111111111111111111-2222222222222222-01";
            let built = apply_w3c_trace_headers(
                http.get(format!("http://{addr}/healthz"))
                    .header("TraceParent", explicit_tp),
            )
            .build()
            .expect("construir requisição com traceparent explícito");
            let tp_values: Vec<&str> = built
                .headers()
                .get_all("traceparent")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .collect();
            assert_eq!(
                tp_values,
                vec![explicit_tp],
                "apply_w3c_trace_headers não deve sobrescrever nem duplicar traceparent explícito"
            );
            assert_eq!(
                built
                    .headers()
                    .get("tracestate")
                    .and_then(|v| v.to_str().ok()),
                Some(expected_tracestate),
                "apply_w3c_trace_headers deve injetar tracestate quando ausente"
            );
        }

        // 2. `ArkheRuntimeClient::healthz` e `RuntimeCredentialProvider::TokenExchange`.
        let client = ArkheRuntimeClient::new(format!("http://{addr}"), None).unwrap();
        let exchange =
            RuntimeCredentialProvider::token_exchange(format!("http://{addr}/oauth/token"))
                .unwrap();

        async {
            let hz = client.healthz().await.expect("healthz deve suceder");
            assert_eq!(hz["status"], "ok");
            let tok = exchange
                .credential_for_actor("tenant-w3c")
                .await
                .expect("token_exchange deve suceder");
            assert_eq!(tok.as_deref(), Some("exchanged-token-w3c"));
        }
        .instrument(span)
        .await;

        let (hz_tp, hz_ts) = healthz_headers
            .lock()
            .unwrap()
            .clone()
            .expect("healthz deve ter sido chamado");
        assert!(
            hz_tp.starts_with(&format!("00-{expected_trace_id}-")),
            "GET /healthz deve propagar traceparent W3C, obtido: {hz_tp:?}"
        );
        assert_eq!(hz_ts.as_deref(), Some(expected_tracestate));

        let (ex_tp, ex_ts) = exchange_headers
            .lock()
            .unwrap()
            .clone()
            .expect("TokenExchange deve ter sido chamado");
        assert!(
            ex_tp.starts_with(&format!("00-{expected_trace_id}-")),
            "POST /oauth/token (TokenExchange) deve propagar traceparent W3C, obtido: {ex_tp:?}"
        );
        assert_eq!(ex_ts.as_deref(), Some(expected_tracestate));

        server.abort();
    }

    #[test]
    fn proposed_work_serializes_tau_label_and_adapter_manifest_id_and_rejects_self_authorizing() {
        let work = ProposedWork::from_prompt("mcp-actor", "analisar", "text_generation", None, 42)
            .with_tau_epistemic_label(TauEpistemicLabel::Hipotese)
            .with_adapter_manifest_id("AOS.UCF.ADAPTER:ARKHE-AI-MCP-01")
            .expect("adapter_manifest_id canônico deve ser aceito");

        let serialized = serde_json::to_value(&work).expect("serialização de ProposedWork");
        assert_eq!(serialized["tau_epistemic_label"], "HIPÓTESE");
        assert_eq!(
            serialized["adapter_manifest_id"],
            "AOS.UCF.ADAPTER:ARKHE-AI-MCP-01"
        );

        let roundtrip: ProposedWork =
            serde_json::from_value(serialized).expect("desserialização de ProposedWork");
        assert_eq!(
            roundtrip.tau_epistemic_label,
            Some(TauEpistemicLabel::Hipotese)
        );
        assert_eq!(
            roundtrip.adapter_manifest_id.as_deref(),
            Some("AOS.UCF.ADAPTER:ARKHE-AI-MCP-01")
        );

        for forbidden in [
            "CONFIRMADO",
            "CONFIRMED",
            "VERIFIED",
            "COMPLETED",
            "AUTORIZADO",
            "APROVADO",
        ] {
            let err = serde_json::from_value::<TauEpistemicLabel>(serde_json::json!(forbidden))
                .expect_err("rótulo auto-autorizante deve falhar fechado");
            assert!(!err.to_string().is_empty());
        }

        for invalid_id in ["", "   ", "../escape", "id com espaco"] {
            assert!(
                validate_adapter_manifest_id(invalid_id).is_err(),
                "adapter_manifest_id inválido `{invalid_id}` deve ser rejeitado"
            );
        }
    }

    #[test]
    fn try_from_protected_prompt_requires_valid_manifest_and_envelope_without_synthetic_telemetry()
    {
        let envelope = build_scoped_dispatch_envelope(
            "arkhe-capability-broker",
            "auth-dec-protected-001",
            "payment-gateway",
            "payment",
            "tenant-prod",
            1_735_689_600_000,
            1,
            1,
        );

        let work = ProposedWork::try_from_protected_prompt(
            "arkhe-capability-broker",
            "liquidar pagamento AP2",
            "payment",
            Some("policy:ap2-v1"),
            1_735_689_600,
            TauEpistemicLabel::Derivado,
            "AOS.UCF.ADAPTER:ARKHE-BROKER-01",
            envelope.clone(),
            None,
        )
        .expect("proposta protegida canônica deve ser construída");

        assert_eq!(work.tau_epistemic_label, Some(TauEpistemicLabel::Derivado));
        assert_eq!(
            work.adapter_manifest_id.as_deref(),
            Some("AOS.UCF.ADAPTER:ARKHE-BROKER-01")
        );
        assert!(work.agi_protocol_envelope.is_some());
        assert!(
            work.telemetry.is_none(),
            "try_from_protected_prompt não pode injetar TelemetryInput::default()"
        );

        // adapter_manifest_id inválido deve falhar fechado.
        let bad_manifest = ProposedWork::try_from_protected_prompt(
            "arkhe-capability-broker",
            "liquidar pagamento AP2",
            "payment",
            Some("policy:ap2-v1"),
            1_735_689_600,
            TauEpistemicLabel::Derivado,
            "../invalid",
            envelope.clone(),
            None,
        );
        assert!(matches!(
            bad_manifest,
            Err(RuntimeClientError::InvalidAdapterManifestId(_))
        ));

        // AgiProtocolDispatchEnvelope fora de VERIFIED_IN_SCOPE deve falhar fechado.
        let mut unverified_envelope = envelope;
        unverified_envelope.identity_binding.binding_lifecycle_state =
            IdentityLifecycleState::Authenticated;
        let bad_envelope = ProposedWork::try_from_protected_prompt(
            "arkhe-capability-broker",
            "liquidar pagamento AP2",
            "payment",
            Some("policy:ap2-v1"),
            1_735_689_600,
            TauEpistemicLabel::Derivado,
            "AOS.UCF.ADAPTER:ARKHE-BROKER-01",
            unverified_envelope,
            None,
        );
        assert!(matches!(
            bad_envelope,
            Err(RuntimeClientError::InvalidAgiProtocolEnvelope(_))
        ));

        // TauEpistemicLabel::from_str aceita rótulos canônicos e rejeita auto-autorizantes.
        assert_eq!(
            "HIPÓTESE".parse::<TauEpistemicLabel>().unwrap(),
            TauEpistemicLabel::Hipotese
        );
        assert!("CONFIRMADO".parse::<TauEpistemicLabel>().is_err());
    }
}
