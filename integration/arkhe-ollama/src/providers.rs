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
use std::pin::Pin;
use std::time::Duration;

use arkhe_cognition_sdk::model_provider::{ModelProviderError, WeightPin};
use reqwest::{Client, Url};
use serde_json::Value;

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
        if !matches!(parsed.scheme(), "http" | "https")
            || parsed.host_str().is_none()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return Err(ModelProviderError::InvalidRequest(
                "base_url deve ser HTTP(S) sem credenciais embutidas, query ou fragmento".into(),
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
