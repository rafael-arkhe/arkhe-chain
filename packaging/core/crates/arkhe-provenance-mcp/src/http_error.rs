//! Adaptador compartilhado de erros HTTP estruturados com negociação `Accept-Language`,
//! suporte a RFC 9457 (`application/problem+json`) e extrator JSON estrito F0.1 (`StrictJson`).

use arkhe_l10n::Locale;
use arkhe_verify_core::{parse_json_value_no_duplicate_keys, StrictJsonParseError};
use axum::body::Bytes;
use axum::extract::{FromRequest, OptionalFromRequest, Request};
use axum::http::header::{HeaderName, HeaderValue, CONTENT_LANGUAGE, CONTENT_TYPE, VARY};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Media type canônico RFC 9457 para respostas de erro HTTP.
pub const PROBLEM_JSON_CONTENT_TYPE: &str = "application/problem+json";

/// Envelope único RFC 9457 (`application/problem+json`) sem vazamento de detalhes internos.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProblemDetails {
    #[serde(rename = "type")]
    pub problem_type: String,
    pub title: String,
    pub status: u16,
    pub detail: String,
    pub code: String,
    #[serde(flatten, default, skip_serializing_if = "Map::is_empty")]
    pub extensions: Map<String, Value>,
}

impl ProblemDetails {
    /// Constrói um `ProblemDetails` RFC 9457 a partir do status HTTP, código de máquina e detalhe sanitizado.
    pub fn new(status: StatusCode, code: impl Into<String>, detail: impl Into<String>) -> Self {
        let code_str = code.into();
        let slug = code_str.to_ascii_lowercase().replace('_', "-");
        Self {
            problem_type: format!("urn:arkhe:problem:{slug}"),
            title: status.canonical_reason().unwrap_or("Error").to_string(),
            status: status.as_u16(),
            detail: detail.into(),
            code: code_str,
            extensions: Map::new(),
        }
    }

    /// Adiciona um membro de extensão RFC 9457 (§3.2).
    pub fn with_extension(mut self, key: impl Into<String>, value: Value) -> Self {
        self.extensions.insert(key.into(), value);
        self
    }

    /// Converte para [`Response`] com `Content-Type: application/problem+json` e cabeçalhos extras opcionais.
    pub fn into_response_with_headers(
        self,
        extra_headers: &[(HeaderName, HeaderValue)],
    ) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let body = serde_json::to_vec(&self).unwrap_or_else(|_| {
            br#"{"type":"urn:arkhe:problem:internal","title":"Internal Server Error","status":500,"detail":"Internal error","code":"internal"}"#.to_vec()
        });
        let mut resp = (status, body).into_response();
        resp.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static(PROBLEM_JSON_CONTENT_TYPE),
        );
        for (name, value) in extra_headers {
            resp.headers_mut().insert(name.clone(), value.clone());
        }
        resp
    }
}

impl IntoResponse for ProblemDetails {
    fn into_response(self) -> Response {
        self.into_response_with_headers(&[])
    }
}

/// Rejeição estruturada do extrator [`StrictJson`] em formato RFC 9457 (`ProblemDetails`)
/// com cabeçalhos de negociação de idioma (`Content-Language` e `Vary: Accept-Language`).
#[derive(Debug, Clone)]
pub struct StrictJsonRejection {
    pub problem: Box<ProblemDetails>,
    pub locale: Locale,
}

impl StrictJsonRejection {
    fn new(
        status: StatusCode,
        locale: Locale,
        code: &'static str,
        detail: impl Into<String>,
    ) -> Self {
        let detail = detail.into();
        let problem = ProblemDetails::new(status, code, detail.clone())
            .with_extension("error", Value::String(detail.clone()))
            .with_extension("message", Value::String(detail));
        Self {
            problem: Box::new(problem),
            locale,
        }
    }
}

impl IntoResponse for StrictJsonRejection {
    fn into_response(self) -> Response {
        let mut resp = (*self.problem).into_response();
        apply_language_headers(resp.headers_mut(), self.locale);
        resp
    }
}

fn is_json_content_type(headers: &HeaderMap) -> bool {
    let Some(content_type) = headers.get(CONTENT_TYPE) else {
        return false;
    };
    let Ok(raw) = content_type.to_str() else {
        return false;
    };
    let essence = raw.split(';').next().unwrap_or("").trim();
    if essence.eq_ignore_ascii_case("application/json") {
        return true;
    }
    if let Some((ty, sub)) = essence.split_once('/') {
        ty.eq_ignore_ascii_case("application")
            && sub
                .rsplit_once('+')
                .is_some_and(|(_, suffix)| suffix.eq_ignore_ascii_case("json"))
    } else {
        false
    }
}

fn strict_json_parse_error_to_rejection(
    err: StrictJsonParseError,
    locale: Locale,
) -> StrictJsonRejection {
    match err {
        StrictJsonParseError::DuplicateKey(msg) => {
            let detail = match locale {
                Locale::EnUs => format!("FAIL_CLOSED: duplicate JSON key rejected: {msg}"),
                Locale::PtBr | Locale::PtPt => {
                    format!("FAIL_CLOSED: chave JSON duplicada rejeitada: {msg}")
                }
            };
            StrictJsonRejection::new(
                StatusCode::BAD_REQUEST,
                locale,
                "DUPLICATE_JSON_KEY",
                detail,
            )
        }
        StrictJsonParseError::MaxDepthExceeded { max_depth } => {
            let detail = match locale {
                Locale::EnUs => {
                    format!("FAIL_CLOSED: JSON nesting depth exceeds maximum of {max_depth}")
                }
                Locale::PtBr | Locale::PtPt => {
                    format!(
                        "FAIL_CLOSED: profundidade de aninhamento JSON excede o limite de {max_depth}"
                    )
                }
            };
            StrictJsonRejection::new(
                StatusCode::BAD_REQUEST,
                locale,
                "JSON_MAX_DEPTH_EXCEEDED",
                detail,
            )
        }
        StrictJsonParseError::TrailingData(msg) => {
            let detail = match locale {
                Locale::EnUs => format!("FAIL_CLOSED: trailing data after JSON payload: {msg}"),
                Locale::PtBr | Locale::PtPt => {
                    format!("FAIL_CLOSED: tokens remanescentes após payload JSON: {msg}")
                }
            };
            StrictJsonRejection::new(StatusCode::BAD_REQUEST, locale, "INVALID_JSON", detail)
        }
        StrictJsonParseError::Syntax(msg) => {
            let detail = match locale {
                Locale::EnUs => format!("FAIL_CLOSED: invalid JSON payload: {msg}"),
                Locale::PtBr | Locale::PtPt => {
                    format!("FAIL_CLOSED: payload JSON inválido: {msg}")
                }
            };
            StrictJsonRejection::new(StatusCode::BAD_REQUEST, locale, "INVALID_JSON", detail)
        }
    }
}

fn deserialize_strict_json_bytes<T: DeserializeOwned>(
    bytes: &[u8],
    locale: Locale,
) -> Result<T, StrictJsonRejection> {
    parse_json_value_no_duplicate_keys(bytes)
        .map_err(|err| strict_json_parse_error_to_rejection(err, locale))?;

    serde_json::from_slice::<T>(bytes).map_err(|err| {
        let (status, code) = if err.is_data() {
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                "UNPROCESSABLE_JSON_PAYLOAD",
            )
        } else {
            (StatusCode::BAD_REQUEST, "INVALID_JSON")
        };
        let detail = match locale {
            Locale::EnUs => format!("invalid JSON payload: {err}"),
            Locale::PtBr | Locale::PtPt => format!("payload JSON inválido: {err}"),
        };
        StrictJsonRejection::new(status, locale, code, detail)
    })
}

/// Extrator JSON estrito F0.1 para rotas Axum de `arkhe-provenance-mcp`.
///
/// Valida `Content-Type` (`application/json` ou `application/*+json`), respeita
/// `DefaultBodyLimit`, rejeita chaves JSON duplicadas em qualquer profundidade com
/// `400 Bad Request` (`ProblemDetails` / RFC 9457) via
/// [`arkhe_verify_core::parse_json_value_no_duplicate_keys`] e preserva
/// `422 Unprocessable Entity` para erros de esquema/campos desconhecidos.
#[derive(Debug, Clone, Copy, Default)]
pub struct StrictJson<T>(pub T);

impl<S, T> FromRequest<S> for StrictJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = StrictJsonRejection;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let locale = resolve_locale(req.headers());
        if !is_json_content_type(req.headers()) {
            let detail = match locale {
                Locale::EnUs => "Content-Type header must be application/json",
                Locale::PtBr | Locale::PtPt => "cabeçalho Content-Type deve ser application/json",
            };
            return Err(StrictJsonRejection::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                locale,
                "UNSUPPORTED_MEDIA_TYPE",
                detail,
            ));
        }

        let bytes = Bytes::from_request(req, state).await.map_err(|rejection| {
            let detail = match locale {
                Locale::EnUs => {
                    format!(
                        "failed to read HTTP request body: {}",
                        rejection.body_text()
                    )
                }
                Locale::PtBr | Locale::PtPt => format!(
                    "falha ao ler corpo HTTP da requisição: {}",
                    rejection.body_text()
                ),
            };
            StrictJsonRejection::new(rejection.status(), locale, "INVALID_REQUEST_BODY", detail)
        })?;

        let value = deserialize_strict_json_bytes::<T>(&bytes, locale)?;
        Ok(Self(value))
    }
}

impl<S, T> OptionalFromRequest<S> for StrictJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = StrictJsonRejection;

    async fn from_request(req: Request, state: &S) -> Result<Option<Self>, Self::Rejection> {
        let locale = resolve_locale(req.headers());
        if req.headers().get(CONTENT_TYPE).is_none() {
            let bytes = Bytes::from_request(req, state).await.map_err(|rejection| {
                let detail = match locale {
                    Locale::EnUs => {
                        format!(
                            "failed to read HTTP request body: {}",
                            rejection.body_text()
                        )
                    }
                    Locale::PtBr | Locale::PtPt => format!(
                        "falha ao ler corpo HTTP da requisição: {}",
                        rejection.body_text()
                    ),
                };
                StrictJsonRejection::new(rejection.status(), locale, "INVALID_REQUEST_BODY", detail)
            })?;
            if bytes.is_empty() {
                return Ok(None);
            }
            let detail = match locale {
                Locale::EnUs => "Content-Type header must be application/json",
                Locale::PtBr | Locale::PtPt => "cabeçalho Content-Type deve ser application/json",
            };
            return Err(StrictJsonRejection::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                locale,
                "UNSUPPORTED_MEDIA_TYPE",
                detail,
            ));
        }

        <Self as FromRequest<S>>::from_request(req, state)
            .await
            .map(Some)
    }
}

/// Resolve o idioma negociado a partir do cabeçalho `Accept-Language` (padrão `pt-BR`).
pub fn resolve_locale(headers: &HeaderMap) -> Locale {
    let raw = headers.get("accept-language").and_then(|v| v.to_str().ok());
    Locale::from_accept_language(raw)
}

/// Aplica os cabeçalhos padrão de idioma (`Content-Language` e `Vary: Accept-Language`).
pub fn apply_language_headers(headers: &mut HeaderMap, locale: Locale) {
    headers.insert(CONTENT_LANGUAGE, HeaderValue::from_static(locale.as_str()));
    headers.insert(VARY, HeaderValue::from_static("Accept-Language"));
}

/// Erro HTTP estruturado com código imutável e mensagem localizada via `arkhe-l10n`.
#[derive(Debug, Clone)]
pub struct HttpApiError {
    pub status: StatusCode,
    pub locale: Locale,
    pub code: &'static str,
    pub message: String,
    pub extra: Map<String, Value>,
    pub extra_headers: Vec<(HeaderName, HeaderValue)>,
}

impl HttpApiError {
    pub fn new(status: StatusCode, locale: Locale, code: &'static str, key: &str) -> Self {
        let message = arkhe_l10n::t_for(locale, key).to_string();
        Self {
            status,
            locale,
            code,
            message,
            extra: Map::new(),
            extra_headers: Vec::new(),
        }
    }

    pub fn with_message(
        status: StatusCode,
        locale: Locale,
        code: &'static str,
        message: impl Into<String>,
    ) -> Self {
        Self {
            status,
            locale,
            code,
            message: message.into(),
            extra: Map::new(),
            extra_headers: Vec::new(),
        }
    }

    pub fn with_field(mut self, key: impl Into<String>, value: Value) -> Self {
        self.extra.insert(key.into(), value);
        self
    }

    pub fn with_header(mut self, name: &'static str, value: &str) -> Self {
        if let Ok(hv) = HeaderValue::from_str(value) {
            self.extra_headers.push((HeaderName::from_static(name), hv));
        }
        self
    }
}

impl IntoResponse for HttpApiError {
    fn into_response(self) -> Response {
        let mut body = Map::new();
        body.insert("code".into(), Value::String(self.code.to_string()));
        body.insert("error".into(), Value::String(self.message.clone()));
        body.insert("message".into(), Value::String(self.message));
        for (k, v) in self.extra {
            body.insert(k, v);
        }
        let mut resp = (self.status, Json(Value::Object(body))).into_response();
        apply_language_headers(resp.headers_mut(), self.locale);
        for (name, value) in self.extra_headers {
            resp.headers_mut().insert(name, value);
        }
        resp
    }
}
