//! Contratos de egress HTTP e configuração para adapters multi-provedor sob
//! [`arkhe_cognition_sdk::model_provider::ModelProvider`].
//!
//! Fronteira selada:
//! - Credenciais (`SecretKey`), leitura de variáveis de ambiente e transporte HTTP
//!   (`reqwest`) permanecem estritamente isolados neste crate de integração, fora de
//!   `cognition/arkhe-cognition-sdk` e de qualquer crate sob `cognition/`.
//! - Toda saída de modelo remoto é dado não confiável (`WeightPin::RemoteSnapshot`,
//!   `unattested_remote_inference = true`) e nunca constitui autorização.

use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::time::Duration;

use arkhe_cognition_sdk::model_provider::{
    ComparableProposal, FinishReason, ModelFuture, ModelProposal, ModelProvider,
    ModelProviderError, ModelRequest, WeightPin,
};
use arkhe_core::Digest32;
use reqwest::{Client, Url};
use serde::Deserialize;
use serde_json::{json, Value};

/// Limite máximo de corpo de resposta HTTP (1 MiB) para proteção contra respostas anômalas.
pub const MAX_RESPONSE_BODY_BYTES: usize = 1024 * 1024;

/// Versão padrão do cabeçalho `anthropic-version` da Anthropic Messages API.
pub const DEFAULT_ANTHROPIC_VERSION: &str = "2023-06-01";

/// Chave de API encapsulada com `Debug` e `Display` sempre sanitizados (`[REDACTED]`).
///
/// Intencionalmente não implementa `Serialize` para impedir serialização acidental
/// em logs, recibos ou payloads de telemetria.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretKey(String);

impl SecretKey {
    /// Cria uma chave validada (não vazia e sem quebras de linha CR/LF).
    pub fn new(raw: impl Into<String>) -> Result<Self, ModelProviderError> {
        let value = raw.into();
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return Err(ModelProviderError::InvalidRequest(
                "chave de API ausente ou vazia".into(),
            ));
        }
        if value.contains('\r') || value.contains('\n') {
            return Err(ModelProviderError::InvalidRequest(
                "chave de API contém caracteres de controle inválidos".into(),
            ));
        }
        Ok(Self(trimmed.to_string()))
    }

    /// Expõe o valor bruto apenas para montagem de cabeçalhos de autenticação na camada de egress.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Remove qualquer ocorrência literal da chave em mensagens de erro ou diagnóstico.
    pub fn redact_in(&self, text: &str) -> String {
        if self.0.is_empty() {
            return text.to_string();
        }
        text.replace(&self.0, "[REDACTED]")
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

impl fmt::Display for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Requisição HTTP JSON enviada pela abstração [`HttpTransport`].
#[derive(Clone)]
pub struct HttpRequest {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Value,
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let header_names: Vec<&str> = self.headers.iter().map(|(k, _)| k.as_str()).collect();
        f.debug_struct("HttpRequest")
            .field("url", &self.url)
            .field("header_names", &header_names)
            .field("body_redacted", &true)
            .finish()
    }
}

/// Resposta HTTP bruta retornada pela abstração [`HttpTransport`].
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Erros de transporte HTTP retornados por [`HttpTransport`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HttpTransportError {
    #[error("requisição HTTP expirou por timeout")]
    Timeout,
    #[error("corpo da resposta HTTP excede o limite de {MAX_RESPONSE_BODY_BYTES} bytes")]
    ResponseTooLarge,
    #[error("falha de transporte HTTP: {0}")]
    Transport(String),
}

/// Futuro boxed padrão (`std`) para [`HttpTransport`].
pub type HttpFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Contrato de transporte HTTP injetável para testes determinísticos offline e egress real via `reqwest`.
pub trait HttpTransport: Send + Sync {
    fn post_json<'a>(
        &'a self,
        request: HttpRequest,
    ) -> HttpFuture<'a, Result<HttpResponse, HttpTransportError>>;
}

/// Implementação de [`HttpTransport`] baseada em `reqwest` com redirecionamentos,
/// proxy implícito e retentativas desabilitados (*fail-closed*).
#[derive(Clone)]
pub struct ReqwestHttpTransport {
    client: Client,
}

impl ReqwestHttpTransport {
    /// Cria um transporte `reqwest` com timeout explícito.
    pub fn new(timeout: Duration) -> Result<Self, ModelProviderError> {
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(timeout)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .build()
            .map_err(|_| {
                ModelProviderError::Unavailable("falha ao inicializar cliente HTTP".into())
            })?;
        Ok(Self { client })
    }
}

impl HttpTransport for ReqwestHttpTransport {
    fn post_json<'a>(
        &'a self,
        request: HttpRequest,
    ) -> HttpFuture<'a, Result<HttpResponse, HttpTransportError>> {
        Box::pin(async move {
            let mut builder = self.client.post(&request.url);
            for (name, value) in &request.headers {
                builder = builder.header(name.as_str(), value.as_str());
            }
            let mut response = builder.json(&request.body).send().await.map_err(|err| {
                if err.is_timeout() {
                    HttpTransportError::Timeout
                } else {
                    HttpTransportError::Transport("erro de conexão ou protocolo HTTP".into())
                }
            })?;

            let status = response.status().as_u16();
            if response
                .content_length()
                .is_some_and(|n| n > MAX_RESPONSE_BODY_BYTES as u64)
            {
                return Err(HttpTransportError::ResponseTooLarge);
            }

            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(|err| {
                if err.is_timeout() {
                    HttpTransportError::Timeout
                } else {
                    HttpTransportError::Transport("falha ao ler corpo da resposta HTTP".into())
                }
            })? {
                if body.len().saturating_add(chunk.len()) > MAX_RESPONSE_BODY_BYTES {
                    return Err(HttpTransportError::ResponseTooLarge);
                }
                body.extend_from_slice(&chunk);
            }

            Ok(HttpResponse { status, body })
        })
    }
}

/// Catálogo fechado dos 6 provedores remotos suportados nesta camada de egress.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RemoteProviderKind {
    Google,
    OpenAi,
    Anthropic,
    DeepSeek,
    Qwen,
    Xai,
}

impl RemoteProviderKind {
    /// Identificador canônico do provedor gravado em `WeightPin::RemoteSnapshot::provider`.
    pub const fn provider_name(self) -> &'static str {
        match self {
            Self::Google => "google",
            Self::OpenAi => "openai",
            Self::Anthropic => "anthropic",
            Self::DeepSeek => "deepseek",
            Self::Qwen => "qwen",
            Self::Xai => "xai",
        }
    }

    /// Família lógica distinta por provedor para deduplicação anti-*echo chamber* no consenso.
    pub const fn default_model_family(self) -> &'static str {
        match self {
            Self::Google => "google-gemini",
            Self::OpenAi => "openai",
            Self::Anthropic => "anthropic-claude",
            Self::DeepSeek => "deepseek",
            Self::Qwen => "qwen",
            Self::Xai => "xai-grok",
        }
    }

    /// Endpoint base padrão da API de cada provedor.
    pub const fn default_base_url(self) -> &'static str {
        match self {
            Self::Google => "https://generativelanguage.googleapis.com/v1beta",
            Self::OpenAi => "https://api.openai.com/v1",
            Self::Anthropic => "https://api.anthropic.com/v1",
            Self::DeepSeek => "https://api.deepseek.com/v1",
            Self::Qwen => "https://dashscope.aliyuncs.com/compatible-mode/v1",
            Self::Xai => "https://api.x.ai/v1",
        }
    }

    /// Variável de ambiente padrão para leitura da credencial na camada de egress.
    pub const fn default_api_key_env(self) -> &'static str {
        match self {
            Self::Google => "GEMINI_API_KEY",
            Self::OpenAi => "OPENAI_API_KEY",
            Self::Anthropic => "ANTHROPIC_API_KEY",
            Self::DeepSeek => "DEEPSEEK_API_KEY",
            Self::Qwen => "DASHSCOPE_API_KEY",
            Self::Xai => "XAI_API_KEY",
        }
    }

    /// Indica se o provedor utiliza o protocolo OpenAI-compatible (`/chat/completions`).
    pub const fn is_openai_compatible(self) -> bool {
        matches!(self, Self::OpenAi | Self::DeepSeek | Self::Qwen | Self::Xai)
    }
}

/// Configuração validada de um provedor remoto sob a fronteira de egress.
///
/// Invariante Stage 3 KV: quando `max_context_tokens` está definido, deve respeitar
/// `default_max_output_tokens < max_context_tokens` para reservar orçamento ao prompt.
#[derive(Debug, Clone)]
pub struct RemoteProviderConfig {
    pub kind: RemoteProviderKind,
    pub base_url: String,
    pub api_key: SecretKey,
    pub model_id: String,
    pub model_family: String,
    pub snapshot_id: String,
    pub timeout_seconds: u64,
    pub default_max_output_tokens: u32,
    /// Janela máxima de contexto KV (entrada + saída) opcional para validação de orçamento.
    pub max_context_tokens: Option<u32>,
    pub extra_headers: Vec<(String, String)>,
}

impl RemoteProviderConfig {
    /// Constrói e valida uma configuração usando `base_url` e `model_family` padrões do provedor.
    pub fn new(
        kind: RemoteProviderKind,
        api_key: SecretKey,
        model_id: impl Into<String>,
        snapshot_id: impl Into<String>,
    ) -> Result<Self, ModelProviderError> {
        let cfg = Self {
            kind,
            base_url: kind.default_base_url().to_string(),
            api_key,
            model_id: model_id.into(),
            model_family: kind.default_model_family().to_string(),
            snapshot_id: snapshot_id.into(),
            timeout_seconds: 30,
            default_max_output_tokens: 1024,
            max_context_tokens: None,
            extra_headers: Vec::new(),
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Carrega a chave de API da variável de ambiente padrão do provedor (estritamente fora de `cognition/`).
    pub fn from_env(
        kind: RemoteProviderKind,
        model_id: impl Into<String>,
        snapshot_id: impl Into<String>,
    ) -> Result<Self, ModelProviderError> {
        let env_var = kind.default_api_key_env();
        let raw_key = std::env::var(env_var).map_err(|_| {
            ModelProviderError::InvalidRequest(format!(
                "variável de ambiente {env_var} ausente para provedor {}",
                kind.provider_name()
            ))
        })?;
        let api_key = SecretKey::new(raw_key)?;
        Self::new(kind, api_key, model_id, snapshot_id)
    }

    /// Sobrescreve o `base_url` (ex.: endpoint compatível ou servidor local em testes offline).
    pub fn with_base_url(
        mut self,
        base_url: impl Into<String>,
    ) -> Result<Self, ModelProviderError> {
        self.base_url = base_url.into();
        self.validate()?;
        Ok(self)
    }

    /// Sobrescreve a família lógica do modelo (não pode ser vazia).
    pub fn with_model_family(
        mut self,
        model_family: impl Into<String>,
    ) -> Result<Self, ModelProviderError> {
        self.model_family = model_family.into();
        self.validate()?;
        Ok(self)
    }

    /// Define o timeout da requisição em segundos (`1..=600`).
    pub fn with_timeout_seconds(
        mut self,
        timeout_seconds: u64,
    ) -> Result<Self, ModelProviderError> {
        self.timeout_seconds = timeout_seconds;
        self.validate()?;
        Ok(self)
    }

    /// Define o limite padrão de tokens de saída (`1..=65536`).
    pub fn with_default_max_output_tokens(
        mut self,
        max_tokens: u32,
    ) -> Result<Self, ModelProviderError> {
        self.default_max_output_tokens = max_tokens;
        self.validate()?;
        Ok(self)
    }

    /// Define a janela máxima de contexto KV (`512..=2_097_152`), exigindo
    /// `default_max_output_tokens < max_context_tokens`.
    pub fn with_max_context_tokens(
        mut self,
        max_context_tokens: u32,
    ) -> Result<Self, ModelProviderError> {
        self.max_context_tokens = Some(max_context_tokens);
        self.validate()?;
        Ok(self)
    }

    /// Adiciona cabeçalho extra validado (sem caracteres de controle CR/LF).
    pub fn with_extra_header(
        mut self,
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<Self, ModelProviderError> {
        self.extra_headers.push((name.into(), value.into()));
        self.validate()?;
        Ok(self)
    }

    /// Valida invariantes *fail-closed* de endpoint, credencial, identificação e limites.
    pub fn validate(&self) -> Result<(), ModelProviderError> {
        let parsed = Url::parse(&self.base_url).map_err(|_| {
            ModelProviderError::InvalidRequest("base_url inválida para provedor remoto".into())
        })?;
        let Some(host_raw) = parsed.host_str() else {
            return Err(ModelProviderError::InvalidRequest(
                "base_url deve ser HTTP(S) sem credenciais embutidas, query ou fragmento".into(),
            ));
        };
        if !matches!(parsed.scheme(), "http" | "https")
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return Err(ModelProviderError::InvalidRequest(
                "base_url deve ser HTTP(S) sem credenciais embutidas, query ou fragmento".into(),
            ));
        }
        let host = unbracket_host(host_raw);
        if is_blocked_metadata_hostname(host) || host.parse::<IpAddr>().is_ok_and(is_blocked_ip) {
            return Err(ModelProviderError::InvalidRequest(
                "base_url não pode apontar para endereços privados, link-local, metadata, multicast, reservados ou indefinidos"
                    .into(),
            ));
        }
        if parsed.scheme() != "https" && !is_explicit_loopback_host(host) {
            return Err(ModelProviderError::InvalidRequest(
                "base_url deve usar HTTPS fora de loopback explícito (127.0.0.1, ::1, localhost)"
                    .into(),
            ));
        }
        if self.model_id.trim().is_empty()
            || self.model_family.trim().is_empty()
            || self.snapshot_id.trim().is_empty()
        {
            return Err(ModelProviderError::InvalidRequest(
                "model_id, model_family e snapshot_id devem ser não vazios".into(),
            ));
        }
        if !(1..=600).contains(&self.timeout_seconds) {
            return Err(ModelProviderError::InvalidRequest(
                "timeout_seconds deve estar entre 1 e 600".into(),
            ));
        }
        if !(1..=65_536).contains(&self.default_max_output_tokens) {
            return Err(ModelProviderError::InvalidRequest(
                "default_max_output_tokens deve estar entre 1 e 65536".into(),
            ));
        }
        if let Some(max_ctx) = self.max_context_tokens {
            if !(512..=2_097_152).contains(&max_ctx) {
                return Err(ModelProviderError::InvalidRequest(
                    "max_context_tokens deve estar entre 512 e 2097152".into(),
                ));
            }
            if self.default_max_output_tokens >= max_ctx {
                return Err(ModelProviderError::InvalidRequest(
                    "default_max_output_tokens deve ser estritamente menor que max_context_tokens"
                        .into(),
                ));
            }
        }
        for (name, value) in &self.extra_headers {
            if name.trim().is_empty()
                || name.contains('\r')
                || name.contains('\n')
                || value.contains('\r')
                || value.contains('\n')
            {
                return Err(ModelProviderError::InvalidRequest(
                    "cabeçalho extra inválido".into(),
                ));
            }
        }
        Ok(())
    }

    /// Retorna o [`WeightPin::RemoteSnapshot`] canônico associado a esta configuração.
    pub fn weight_pin(&self) -> WeightPin {
        WeightPin::RemoteSnapshot {
            provider: self.kind.provider_name().to_string(),
            model_id: self.model_id.clone(),
            snapshot_id: self.snapshot_id.clone(),
        }
    }

    /// Concatena um caminho relativo ao `base_url` sem perder o prefixo de versão (ex.: `/v1`).
    pub fn endpoint_url(&self, suffix: &str) -> String {
        let base = self.base_url.trim_end_matches('/');
        let path = suffix.trim_start_matches('/');
        format!("{base}/{path}")
    }
}

fn unbracket_host(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

fn is_blocked_metadata_hostname(host: &str) -> bool {
    let normalized = host.trim_end_matches('.');
    normalized.is_empty()
        || normalized.eq_ignore_ascii_case("metadata")
        || normalized.eq_ignore_ascii_case("metadata.google.internal")
        || normalized.eq_ignore_ascii_case("metadata.goog")
        || normalized.eq_ignore_ascii_case("instance-data")
        || normalized.eq_ignore_ascii_case("metadata.aws.internal")
        || normalized.eq_ignore_ascii_case("metadata.azure.internal")
}

fn is_blocked_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    let is_cgnat = octets[0] == 100 && (octets[1] & 0xc0) == 64;
    let is_reserved = octets[0] >= 240;
    ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_private()
        || ip.is_broadcast()
        || ip.is_multicast()
        || is_cgnat
        || is_reserved
}

fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_blocked_ipv4(mapped);
            }
            let segs = v6.segments();
            let is_v4_compatible = segs[0] == 0
                && segs[1] == 0
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0
                && (segs[6] != 0 || segs[7] > 1);
            if is_v4_compatible {
                let compat_v4 = Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xff) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xff) as u8,
                );
                return is_blocked_ipv4(compat_v4);
            }
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            let is_ula = (segs[0] & 0xfe00) == 0xfc00;
            let is_aws_imds_v6 = segs == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];
            v6.is_unspecified() || v6.is_multicast() || is_link_local || is_ula || is_aws_imds_v6
        }
    }
}

fn is_explicit_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4 == Ipv4Addr::LOCALHOST,
        Ok(IpAddr::V6(v6)) => v6 == Ipv6Addr::LOCALHOST,
        Err(_) => false,
    }
}

/// Estrutura JSON esperada na saída textual do modelo para projeção em [`ComparableProposal`].
#[derive(Debug, Clone, Deserialize)]
struct StructuredProposalOutput {
    supports_proposal: bool,
    action_class: String,
    #[serde(default)]
    confidence_bps: Option<u16>,
    #[serde(default)]
    proposal_digest_hex: Option<String>,
}

fn format_user_message(request: &ModelRequest) -> String {
    match request
        .payload_json
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(payload) => format!("{}\n\nPayload JSON:\n{}", request.prompt, payload),
        None => request.prompt.clone(),
    }
}

fn effective_max_tokens(config: &RemoteProviderConfig, request: &ModelRequest) -> u32 {
    request
        .max_output_tokens
        .unwrap_or(config.default_max_output_tokens)
        .clamp(1, 65_536)
}

fn strip_optional_json_fence(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("```") {
        let after_lang = rest
            .strip_prefix("json")
            .or_else(|| rest.strip_prefix("JSON"))
            .unwrap_or(rest);
        let after_newline = after_lang
            .strip_prefix("\r\n")
            .or_else(|| after_lang.strip_prefix('\n'))
            .unwrap_or(after_lang);
        if let Some(inner) = after_newline.strip_suffix("```") {
            return inner.trim();
        }
    }
    trimmed
}

fn parse_digest_hex(hex_str: &str) -> Result<Digest32, ModelProviderError> {
    let trimmed = hex_str.trim();
    let raw = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ModelProviderError::InvalidOutput(
            "proposal_digest_hex inválido (esperados 64 dígitos hexadecimais)".into(),
        ));
    }
    let mut bytes = [0u8; 32];
    for (idx, chunk) in raw.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let pair = std::str::from_utf8(chunk).map_err(|_| {
            ModelProviderError::InvalidOutput("proposal_digest_hex não UTF-8".into())
        })?;
        bytes[idx] = u8::from_str_radix(pair, 16).map_err(|_| {
            ModelProviderError::InvalidOutput("proposal_digest_hex malformado".into())
        })?;
    }
    Ok(Digest32(bytes))
}

fn build_proposal(
    config: &RemoteProviderConfig,
    request: &ModelRequest,
    response_model_id: Option<&str>,
    finish_reason: FinishReason,
    raw_text: String,
) -> Result<ModelProposal, ModelProviderError> {
    let provider = config.kind.provider_name();
    let trimmed = raw_text.trim();
    if trimmed.is_empty() {
        return Err(ModelProviderError::InvalidOutput(format!(
            "{provider}: resposta textual vazia"
        )));
    }

    let json_slice = strip_optional_json_fence(trimmed);
    let parsed: StructuredProposalOutput =
        crate::from_strict_json_str(json_slice).map_err(|_| {
            ModelProviderError::InvalidOutput(format!(
                "{provider}: saída não corresponde ao schema JSON estruturado de proposta"
            ))
        })?;

    if parsed.action_class.trim().is_empty() {
        return Err(ModelProviderError::InvalidOutput(format!(
            "{provider}: action_class vazio na proposta"
        )));
    }
    if parsed.confidence_bps.is_some_and(|bps| bps > 10_000) {
        return Err(ModelProviderError::InvalidOutput(format!(
            "{provider}: confidence_bps fora do intervalo 0..=10000"
        )));
    }

    let proposal_digest = match parsed.proposal_digest_hex.as_deref() {
        Some(hex_str) => parse_digest_hex(hex_str)?,
        None => request.request_digest,
    };

    let model_id = response_model_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&config.model_id)
        .to_string();

    Ok(ModelProposal {
        model_family: config.model_family.clone(),
        model_id,
        weight_pin: config.weight_pin(),
        finish_reason,
        comparable: ComparableProposal {
            proposal_digest,
            supports_proposal: parsed.supports_proposal,
            action_class: parsed.action_class,
        },
        confidence_bps: parsed.confidence_bps,
        unattested_remote_inference: true,
        output_payload: raw_text,
        worker_record: None,
    })
}

fn map_transport_error(
    provider: &str,
    err: HttpTransportError,
    secret: &SecretKey,
) -> ModelProviderError {
    match err {
        HttpTransportError::Timeout => {
            ModelProviderError::Unavailable(format!("{provider}: requisição HTTP expirou"))
        }
        HttpTransportError::ResponseTooLarge => ModelProviderError::InvalidOutput(format!(
            "{provider}: corpo da resposta excede {MAX_RESPONSE_BODY_BYTES} bytes"
        )),
        HttpTransportError::Transport(msg) => ModelProviderError::Unavailable(format!(
            "{provider}: falha de transporte HTTP ({})",
            secret.redact_in(&msg)
        )),
    }
}

fn map_http_status_error(provider: &str, status: u16) -> ModelProviderError {
    match status {
        401 | 403 => ModelProviderError::Rejected(format!(
            "{provider}: autenticação ou permissão rejeitada (HTTP {status})"
        )),
        400 | 404 | 422 => ModelProviderError::InvalidRequest(format!(
            "{provider}: requisição rejeitada pela API (HTTP {status})"
        )),
        429 | 500..=599 => ModelProviderError::Unavailable(format!(
            "{provider}: provedor indisponível ou limite excedido (HTTP {status})"
        )),
        _ => {
            ModelProviderError::Unavailable(format!("{provider}: erro HTTP inesperado ({status})"))
        }
    }
}

fn parse_json_response(
    provider: &str,
    response: HttpResponse,
) -> Result<Value, ModelProviderError> {
    if !(200..300).contains(&response.status) {
        return Err(map_http_status_error(provider, response.status));
    }
    crate::from_strict_json_slice(&response.body).map_err(|_| {
        ModelProviderError::InvalidOutput(format!("{provider}: corpo JSON inválido na resposta"))
    })
}

/// Mapeia o campo `finish_reason` da API OpenAI-compatible para [`FinishReason`].
pub fn map_openai_finish_reason(label: Option<&str>) -> FinishReason {
    match label {
        Some(raw) => match raw.trim().to_ascii_lowercase().as_str() {
            "stop" => FinishReason::Stop,
            "length" => FinishReason::Length,
            "content_filter" => FinishReason::Filtered,
            other => FinishReason::from_provider_label(other),
        },
        None => FinishReason::Other,
    }
}

/// Mapeia o campo `stop_reason` da Anthropic Messages API para [`FinishReason`].
pub fn map_anthropic_finish_reason(label: Option<&str>) -> FinishReason {
    match label {
        Some(raw) => match raw.trim().to_ascii_lowercase().as_str() {
            "end_turn" | "stop_sequence" => FinishReason::Stop,
            "max_tokens" => FinishReason::Length,
            "refusal" => FinishReason::Filtered,
            other => FinishReason::from_provider_label(other),
        },
        None => FinishReason::Other,
    }
}

/// Mapeia o campo `finishReason` da Google Gemini API para [`FinishReason`].
pub fn map_gemini_finish_reason(label: Option<&str>) -> FinishReason {
    match label {
        Some(raw) => match raw.trim().to_ascii_lowercase().as_str() {
            "stop" => FinishReason::Stop,
            "max_tokens" => FinishReason::Length,
            "safety" | "recitation" | "blocklist" | "prohibited_content" | "spii"
            | "image_safety" => FinishReason::Filtered,
            other => FinishReason::from_provider_label(other),
        },
        None => FinishReason::Other,
    }
}

/// Base reutilizável OpenAI-compatible (`/chat/completions`) compartilhada por
/// **OpenAI**, **DeepSeek**, **Qwen / DashScope** e **xAI / Grok**.
pub struct OpenAiCompatibleAdapter<T: HttpTransport = ReqwestHttpTransport> {
    config: RemoteProviderConfig,
    transport: T,
}

impl OpenAiCompatibleAdapter<ReqwestHttpTransport> {
    /// Cria um adapter OpenAI-compatible usando [`ReqwestHttpTransport`].
    pub fn new(config: RemoteProviderConfig) -> Result<Self, ModelProviderError> {
        config.validate()?;
        let transport = ReqwestHttpTransport::new(Duration::from_secs(config.timeout_seconds))?;
        Self::with_transport(config, transport)
    }

    /// Construtor dedicado para **OpenAI** (`model_family = "openai"`).
    pub fn openai(
        api_key: SecretKey,
        model_id: impl Into<String>,
        snapshot_id: impl Into<String>,
    ) -> Result<Self, ModelProviderError> {
        Self::new(RemoteProviderConfig::new(
            RemoteProviderKind::OpenAi,
            api_key,
            model_id,
            snapshot_id,
        )?)
    }

    /// Construtor dedicado para **DeepSeek** (`model_family = "deepseek"`).
    pub fn deepseek(
        api_key: SecretKey,
        model_id: impl Into<String>,
        snapshot_id: impl Into<String>,
    ) -> Result<Self, ModelProviderError> {
        Self::new(RemoteProviderConfig::new(
            RemoteProviderKind::DeepSeek,
            api_key,
            model_id,
            snapshot_id,
        )?)
    }

    /// Construtor dedicado para **Qwen / DashScope** (`model_family = "qwen"`).
    pub fn qwen(
        api_key: SecretKey,
        model_id: impl Into<String>,
        snapshot_id: impl Into<String>,
    ) -> Result<Self, ModelProviderError> {
        Self::new(RemoteProviderConfig::new(
            RemoteProviderKind::Qwen,
            api_key,
            model_id,
            snapshot_id,
        )?)
    }

    /// Construtor dedicado para **xAI / Grok** (`model_family = "xai-grok"`).
    pub fn xai(
        api_key: SecretKey,
        model_id: impl Into<String>,
        snapshot_id: impl Into<String>,
    ) -> Result<Self, ModelProviderError> {
        Self::new(RemoteProviderConfig::new(
            RemoteProviderKind::Xai,
            api_key,
            model_id,
            snapshot_id,
        )?)
    }
}

impl<T: HttpTransport> OpenAiCompatibleAdapter<T> {
    /// Cria um adapter OpenAI-compatible com transporte injetável (para testes determinísticos).
    pub fn with_transport(
        config: RemoteProviderConfig,
        transport: T,
    ) -> Result<Self, ModelProviderError> {
        config.validate()?;
        if !config.kind.is_openai_compatible() {
            return Err(ModelProviderError::InvalidRequest(format!(
                "provedor {} não utiliza protocolo OpenAI-compatible",
                config.kind.provider_name()
            )));
        }
        Ok(Self { config, transport })
    }

    /// Retorna a configuração sanitizada do adapter.
    pub fn config(&self) -> &RemoteProviderConfig {
        &self.config
    }

    async fn complete_chat_raw(
        &self,
        system_prompt: Option<&str>,
        user_prompt: &str,
        max_output_tokens: Option<u32>,
        response_format: Option<Value>,
        extra_headers: &[(String, String)],
    ) -> Result<(Option<String>, FinishReason, String), ModelProviderError> {
        crate::validate_request_extra_headers(extra_headers)
            .map_err(|msg| ModelProviderError::InvalidRequest(msg.into()))?;

        let provider = self.config.kind.provider_name();
        let mut messages = Vec::with_capacity(2);
        if let Some(sys) = system_prompt.map(str::trim).filter(|s| !s.is_empty()) {
            messages.push(json!({ "role": "system", "content": sys }));
        }
        messages.push(json!({ "role": "user", "content": user_prompt }));

        let effective_max = max_output_tokens
            .unwrap_or(self.config.default_max_output_tokens)
            .clamp(1, 65_536);

        let mut body = json!({
            "model": self.config.model_id,
            "messages": messages,
            "temperature": 0,
            "max_tokens": effective_max,
            "stream": false
        });
        if let Some(fmt) = response_format {
            body["response_format"] = fmt;
        }

        let mut headers =
            Vec::with_capacity(2 + self.config.extra_headers.len() + extra_headers.len());
        headers.push((
            "Authorization".to_string(),
            format!("Bearer {}", self.config.api_key.expose()),
        ));
        headers.push(("Content-Type".to_string(), "application/json".to_string()));
        headers.extend(self.config.extra_headers.iter().cloned());
        headers.extend(extra_headers.iter().cloned());

        let http_req = HttpRequest {
            url: self.config.endpoint_url("chat/completions"),
            headers,
            body,
        };

        let http_resp = self
            .transport
            .post_json(http_req)
            .await
            .map_err(|err| map_transport_error(provider, err, &self.config.api_key))?;
        let payload = parse_json_response(provider, http_resp)?;

        let choice = payload
            .get("choices")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .ok_or_else(|| {
                ModelProviderError::InvalidOutput(format!("{provider}: resposta sem choices"))
            })?;

        let message = choice.get("message").ok_or_else(|| {
            ModelProviderError::InvalidOutput(format!("{provider}: choice sem objeto message"))
        })?;

        if message
            .get("tool_calls")
            .is_some_and(|t| t.as_array().is_none_or(|a| !a.is_empty()))
        {
            return Err(ModelProviderError::InvalidOutput(format!(
                "{provider}: tool_calls não permitidos em inferência de consenso"
            )));
        }

        let content = message
            .get("content")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ModelProviderError::InvalidOutput(format!(
                    "{provider}: message.content ausente ou não textual"
                ))
            })?
            .to_string();

        let finish_reason =
            map_openai_finish_reason(choice.get("finish_reason").and_then(Value::as_str));
        let response_model = payload
            .get("model")
            .and_then(Value::as_str)
            .map(ToString::to_string);

        Ok((response_model, finish_reason, content))
    }

    /// Executa uma chamada `/chat/completions` OpenAI-compatible (compatível com vLLM/OpenAI)
    /// retornando o conteúdo textual bruto validado (sem `tool_calls` e com sanitização de segredos).
    pub async fn chat_completion(
        &self,
        system_prompt: Option<&str>,
        user_prompt: &str,
        max_output_tokens: Option<u32>,
        response_format: Option<Value>,
    ) -> Result<String, ModelProviderError> {
        self.chat_completion_with_headers(
            system_prompt,
            user_prompt,
            max_output_tokens,
            response_format,
            &[],
        )
        .await
    }

    /// Executa uma chamada `/chat/completions` OpenAI-compatible propagando cabeçalhos HTTP
    /// extras validados (por exemplo, `traceparent`/`tracestate` W3C).
    pub async fn chat_completion_with_headers(
        &self,
        system_prompt: Option<&str>,
        user_prompt: &str,
        max_output_tokens: Option<u32>,
        response_format: Option<Value>,
        extra_headers: &[(String, String)],
    ) -> Result<String, ModelProviderError> {
        let (_, finish_reason, content) = self
            .complete_chat_raw(
                system_prompt,
                user_prompt,
                max_output_tokens,
                response_format,
                extra_headers,
            )
            .await?;
        match finish_reason {
            FinishReason::Stop => {}
            FinishReason::Filtered => {
                return Err(ModelProviderError::Rejected(format!(
                    "{}: resposta bloqueada por filtro de conteúdo",
                    self.config.kind.provider_name()
                )));
            }
            FinishReason::Length => {
                return Err(ModelProviderError::InvalidOutput(format!(
                    "{}: geração truncada por limite de tokens (finish_reason=length)",
                    self.config.kind.provider_name()
                )));
            }
            FinishReason::Other => {
                return Err(ModelProviderError::InvalidOutput(format!(
                    "{}: finish_reason inesperado ou ausente na resposta",
                    self.config.kind.provider_name()
                )));
            }
        }
        if content.trim().is_empty() {
            return Err(ModelProviderError::InvalidOutput(format!(
                "{}: resposta textual vazia",
                self.config.kind.provider_name()
            )));
        }
        Ok(content)
    }
}

impl<T: HttpTransport> ModelProvider for OpenAiCompatibleAdapter<T> {
    fn model_family(&self) -> &str {
        &self.config.model_family
    }

    fn weight_pin(&self) -> WeightPin {
        self.config.weight_pin()
    }

    fn propose<'a>(
        &'a self,
        request: &'a ModelRequest,
    ) -> ModelFuture<'a, Result<ModelProposal, ModelProviderError>> {
        Box::pin(async move {
            let user_message = format_user_message(request);
            let (response_model, finish_reason, content) = self
                .complete_chat_raw(
                    request.system_prompt.as_deref(),
                    &user_message,
                    request.max_output_tokens,
                    None,
                    &[],
                )
                .await?;

            build_proposal(
                &self.config,
                request,
                response_model.as_deref(),
                finish_reason,
                content,
            )
        })
    }
}

/// Adapter nativo para a **Google Gemini API** (`POST /models/{model}:generateContent`).
pub struct GoogleGeminiAdapter<T: HttpTransport = ReqwestHttpTransport> {
    config: RemoteProviderConfig,
    transport: T,
}

impl GoogleGeminiAdapter<ReqwestHttpTransport> {
    /// Cria um adapter Google Gemini usando [`ReqwestHttpTransport`].
    pub fn new(config: RemoteProviderConfig) -> Result<Self, ModelProviderError> {
        config.validate()?;
        let transport = ReqwestHttpTransport::new(Duration::from_secs(config.timeout_seconds))?;
        Self::with_transport(config, transport)
    }
}

impl<T: HttpTransport> GoogleGeminiAdapter<T> {
    /// Cria um adapter Google Gemini com transporte injetável.
    pub fn with_transport(
        config: RemoteProviderConfig,
        transport: T,
    ) -> Result<Self, ModelProviderError> {
        config.validate()?;
        if config.kind != RemoteProviderKind::Google {
            return Err(ModelProviderError::InvalidRequest(
                "GoogleGeminiAdapter exige RemoteProviderKind::Google".into(),
            ));
        }
        Ok(Self { config, transport })
    }

    /// Retorna a configuração sanitizada do adapter.
    pub fn config(&self) -> &RemoteProviderConfig {
        &self.config
    }
}

impl<T: HttpTransport> ModelProvider for GoogleGeminiAdapter<T> {
    fn model_family(&self) -> &str {
        &self.config.model_family
    }

    fn weight_pin(&self) -> WeightPin {
        self.config.weight_pin()
    }

    fn propose<'a>(
        &'a self,
        request: &'a ModelRequest,
    ) -> ModelFuture<'a, Result<ModelProposal, ModelProviderError>> {
        Box::pin(async move {
            let provider = self.config.kind.provider_name();
            let mut body = json!({
                "contents": [{
                    "role": "user",
                    "parts": [{ "text": format_user_message(request) }]
                }],
                "generationConfig": {
                    "temperature": 0,
                    "maxOutputTokens": effective_max_tokens(&self.config, request),
                    "responseMimeType": "application/json"
                }
            });
            if let Some(sys) = request
                .system_prompt
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                body["systemInstruction"] = json!({
                    "parts": [{ "text": sys }]
                });
            }

            let mut headers = Vec::with_capacity(2 + self.config.extra_headers.len());
            headers.push((
                "x-goog-api-key".to_string(),
                self.config.api_key.expose().to_string(),
            ));
            headers.push(("Content-Type".to_string(), "application/json".to_string()));
            headers.extend(self.config.extra_headers.iter().cloned());

            let http_req = HttpRequest {
                url: self
                    .config
                    .endpoint_url(&format!("models/{}:generateContent", self.config.model_id)),
                headers,
                body,
            };

            let http_resp = self
                .transport
                .post_json(http_req)
                .await
                .map_err(|err| map_transport_error(provider, err, &self.config.api_key))?;
            let payload = parse_json_response(provider, http_resp)?;

            let candidates = payload.get("candidates").and_then(Value::as_array);
            let Some(candidate) = candidates.and_then(|arr| arr.first()) else {
                if payload
                    .get("promptFeedback")
                    .and_then(|pf| pf.get("blockReason"))
                    .and_then(Value::as_str)
                    .is_some()
                {
                    return Err(ModelProviderError::Rejected(format!(
                        "{provider}: prompt bloqueado por filtro de segurança"
                    )));
                }
                return Err(ModelProviderError::InvalidOutput(format!(
                    "{provider}: resposta sem candidates"
                )));
            };

            let parts = candidate
                .get("content")
                .and_then(|c| c.get("parts"))
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    ModelProviderError::InvalidOutput(format!(
                        "{provider}: candidate sem content.parts"
                    ))
                })?;

            let mut combined = String::new();
            for part in parts {
                if part.get("functionCall").is_some() {
                    return Err(ModelProviderError::InvalidOutput(format!(
                        "{provider}: functionCall não permitido em inferência de consenso"
                    )));
                }
                if let Some(text) = part.get("text").and_then(Value::as_str) {
                    combined.push_str(text);
                }
            }

            let finish_reason =
                map_gemini_finish_reason(candidate.get("finishReason").and_then(Value::as_str));
            let response_model = payload.get("modelVersion").and_then(Value::as_str);

            build_proposal(
                &self.config,
                request,
                response_model,
                finish_reason,
                combined,
            )
        })
    }
}

/// Adapter nativo para a **Anthropic Messages API** (`POST /messages`).
pub struct AnthropicAdapter<T: HttpTransport = ReqwestHttpTransport> {
    config: RemoteProviderConfig,
    transport: T,
}

impl AnthropicAdapter<ReqwestHttpTransport> {
    /// Cria um adapter Anthropic usando [`ReqwestHttpTransport`].
    pub fn new(config: RemoteProviderConfig) -> Result<Self, ModelProviderError> {
        config.validate()?;
        let transport = ReqwestHttpTransport::new(Duration::from_secs(config.timeout_seconds))?;
        Self::with_transport(config, transport)
    }
}

impl<T: HttpTransport> AnthropicAdapter<T> {
    /// Cria um adapter Anthropic com transporte injetável.
    pub fn with_transport(
        config: RemoteProviderConfig,
        transport: T,
    ) -> Result<Self, ModelProviderError> {
        config.validate()?;
        if config.kind != RemoteProviderKind::Anthropic {
            return Err(ModelProviderError::InvalidRequest(
                "AnthropicAdapter exige RemoteProviderKind::Anthropic".into(),
            ));
        }
        Ok(Self { config, transport })
    }

    /// Retorna a configuração sanitizada do adapter.
    pub fn config(&self) -> &RemoteProviderConfig {
        &self.config
    }
}

impl<T: HttpTransport> ModelProvider for AnthropicAdapter<T> {
    fn model_family(&self) -> &str {
        &self.config.model_family
    }

    fn weight_pin(&self) -> WeightPin {
        self.config.weight_pin()
    }

    fn propose<'a>(
        &'a self,
        request: &'a ModelRequest,
    ) -> ModelFuture<'a, Result<ModelProposal, ModelProviderError>> {
        Box::pin(async move {
            let provider = self.config.kind.provider_name();
            let mut body = json!({
                "model": self.config.model_id,
                "max_tokens": effective_max_tokens(&self.config, request),
                "temperature": 0,
                "messages": [{
                    "role": "user",
                    "content": format_user_message(request)
                }]
            });
            if let Some(sys) = request
                .system_prompt
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                body["system"] = json!(sys);
            }

            let has_custom_version = self
                .config
                .extra_headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("anthropic-version"));
            let mut headers = Vec::with_capacity(3 + self.config.extra_headers.len());
            headers.push((
                "x-api-key".to_string(),
                self.config.api_key.expose().to_string(),
            ));
            if !has_custom_version {
                headers.push((
                    "anthropic-version".to_string(),
                    DEFAULT_ANTHROPIC_VERSION.to_string(),
                ));
            }
            headers.push(("Content-Type".to_string(), "application/json".to_string()));
            headers.extend(self.config.extra_headers.iter().cloned());

            let http_req = HttpRequest {
                url: self.config.endpoint_url("messages"),
                headers,
                body,
            };

            let http_resp = self
                .transport
                .post_json(http_req)
                .await
                .map_err(|err| map_transport_error(provider, err, &self.config.api_key))?;
            let payload = parse_json_response(provider, http_resp)?;

            let blocks = payload
                .get("content")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    ModelProviderError::InvalidOutput(format!(
                        "{provider}: resposta sem array content"
                    ))
                })?;

            let mut combined = String::new();
            for block in blocks {
                let kind = block.get("type").and_then(Value::as_str).unwrap_or("");
                if kind == "tool_use" {
                    return Err(ModelProviderError::InvalidOutput(format!(
                        "{provider}: tool_use não permitido em inferência de consenso"
                    )));
                }
                if kind == "text" {
                    if let Some(text) = block.get("text").and_then(Value::as_str) {
                        combined.push_str(text);
                    }
                }
            }

            let finish_reason =
                map_anthropic_finish_reason(payload.get("stop_reason").and_then(Value::as_str));
            let response_model = payload.get("model").and_then(Value::as_str);

            build_proposal(
                &self.config,
                request,
                response_model,
                finish_reason,
                combined,
            )
        })
    }
}

/// Enum unificado que despacha para o adapter nativo ou OpenAI-compatible conforme [`RemoteProviderKind`].
pub enum RemoteModelAdapter<T: HttpTransport = ReqwestHttpTransport> {
    OpenAiCompatible(OpenAiCompatibleAdapter<T>),
    Google(GoogleGeminiAdapter<T>),
    Anthropic(AnthropicAdapter<T>),
}

impl RemoteModelAdapter<ReqwestHttpTransport> {
    /// Constrói o adapter apropriado a partir de [`RemoteProviderConfig`] usando `reqwest`.
    pub fn from_config(config: RemoteProviderConfig) -> Result<Self, ModelProviderError> {
        match config.kind {
            RemoteProviderKind::Google => Ok(Self::Google(GoogleGeminiAdapter::new(config)?)),
            RemoteProviderKind::Anthropic => Ok(Self::Anthropic(AnthropicAdapter::new(config)?)),
            RemoteProviderKind::OpenAi
            | RemoteProviderKind::DeepSeek
            | RemoteProviderKind::Qwen
            | RemoteProviderKind::Xai => Ok(Self::OpenAiCompatible(OpenAiCompatibleAdapter::new(
                config,
            )?)),
        }
    }
}

impl<T: HttpTransport> RemoteModelAdapter<T> {
    /// Constrói o adapter apropriado com transporte injetável.
    pub fn from_config_with_transport(
        config: RemoteProviderConfig,
        transport: T,
    ) -> Result<Self, ModelProviderError> {
        match config.kind {
            RemoteProviderKind::Google => Ok(Self::Google(GoogleGeminiAdapter::with_transport(
                config, transport,
            )?)),
            RemoteProviderKind::Anthropic => Ok(Self::Anthropic(AnthropicAdapter::with_transport(
                config, transport,
            )?)),
            RemoteProviderKind::OpenAi
            | RemoteProviderKind::DeepSeek
            | RemoteProviderKind::Qwen
            | RemoteProviderKind::Xai => Ok(Self::OpenAiCompatible(
                OpenAiCompatibleAdapter::with_transport(config, transport)?,
            )),
        }
    }
}

impl<T: HttpTransport> ModelProvider for RemoteModelAdapter<T> {
    fn model_family(&self) -> &str {
        match self {
            Self::OpenAiCompatible(a) => a.model_family(),
            Self::Google(a) => a.model_family(),
            Self::Anthropic(a) => a.model_family(),
        }
    }

    fn weight_pin(&self) -> WeightPin {
        match self {
            Self::OpenAiCompatible(a) => a.weight_pin(),
            Self::Google(a) => a.weight_pin(),
            Self::Anthropic(a) => a.weight_pin(),
        }
    }

    fn propose<'a>(
        &'a self,
        request: &'a ModelRequest,
    ) -> ModelFuture<'a, Result<ModelProposal, ModelProviderError>> {
        match self {
            Self::OpenAiCompatible(a) => a.propose(request),
            Self::Google(a) => a.propose(request),
            Self::Anthropic(a) => a.propose(request),
        }
    }
}
