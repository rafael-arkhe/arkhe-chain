//! Adaptador compartilhado de erros HTTP estruturados em RFC 9457 (`application/problem+json`)
//! com negociação `Accept-Language`.
//!
//! Emite sempre o envelope `ProblemDetails` (`type`, `title`, `status`, `detail`, `code`)
//! com `Content-Type: application/problem+json`, além dos cabeçalhos `Content-Language` e
//! `Vary: Accept-Language`.

use arkhe_l10n::Locale;
use axum::http::header::{HeaderName, HeaderValue, CONTENT_LANGUAGE, CONTENT_TYPE, VARY};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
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

/// Erro HTTP estruturado com código de máquina imutável e mensagem localizada via `arkhe-l10n`.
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

    pub fn with_args(
        status: StatusCode,
        locale: Locale,
        code: &'static str,
        key: &str,
        args: &[(&str, &str)],
    ) -> Self {
        let message = arkhe_l10n::t_fmt_for(locale, key, args);
        Self {
            status,
            locale,
            code,
            message,
            extra: Map::new(),
            extra_headers: Vec::new(),
        }
    }

    pub fn with_decision(mut self, decision: &'static str) -> Self {
        self.extra
            .insert("decision".into(), Value::String(decision.to_string()));
        self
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
        let mut problem = ProblemDetails::new(self.status, self.code, self.message.clone())
            .with_extension("error", Value::String(self.message.clone()))
            .with_extension("message", Value::String(self.message));
        for (k, v) in self.extra {
            if !matches!(k.as_str(), "type" | "title" | "status" | "detail" | "code") {
                problem.extensions.insert(k, v);
            }
        }
        let mut resp = problem.into_response_with_headers(&self.extra_headers);
        apply_language_headers(resp.headers_mut(), self.locale);
        resp
    }
}
