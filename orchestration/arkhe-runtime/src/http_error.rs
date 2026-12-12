//! Adaptador compartilhado de erros HTTP estruturados com negociação `Accept-Language`.
//!
//! Emite sempre o envelope JSON `{ "code", "error", "message", ... }` juntamente com os
//! cabeçalhos `Content-Language` e `Vary: Accept-Language`.

use arkhe_l10n::Locale;
use axum::http::header::{HeaderName, HeaderValue, CONTENT_LANGUAGE, VARY};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{Map, Value};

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
