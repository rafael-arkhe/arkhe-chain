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

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    #[test]
    fn resolve_locale_defaults_to_pt_br_and_negotiates_en_us() {
        let empty = HeaderMap::new();
        assert_eq!(resolve_locale(&empty), Locale::PtBr);

        let mut en = HeaderMap::new();
        en.insert("accept-language", HeaderValue::from_static("en-US"));
        assert_eq!(resolve_locale(&en), Locale::EnUs);
    }

    #[tokio::test]
    async fn into_response_emits_envelope_headers_and_extra_fields() {
        let resp = HttpApiError::with_message(
            StatusCode::UNPROCESSABLE_ENTITY,
            Locale::PtBr,
            "UNSUPPORTED_CLAIM",
            "Afirmação sem suporte.",
        )
        .with_field("entity", Value::String("e1".into()))
        .with_header("x-test", "ok")
        .into_response();

        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            resp.headers()
                .get(CONTENT_LANGUAGE)
                .and_then(|v| v.to_str().ok()),
            Some("pt-BR")
        );
        assert_eq!(
            resp.headers().get(VARY).and_then(|v| v.to_str().ok()),
            Some("Accept-Language")
        );
        assert_eq!(
            resp.headers().get("x-test").and_then(|v| v.to_str().ok()),
            Some("ok")
        );
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let json: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["code"], "UNSUPPORTED_CLAIM");
        assert_eq!(json["error"], "Afirmação sem suporte.");
        assert_eq!(json["message"], "Afirmação sem suporte.");
        assert_eq!(json["entity"], "e1");
    }
}
