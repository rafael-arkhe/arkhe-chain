//! Camada compartilhada de localização HTTP para serviços Axum do ecossistema Arkhe.
//!
//! Fornece:
//! - [`resolve_locale`] e [`apply_language_headers`] (RFC 9110, fallback determinístico `pt-BR`).
//! - [`HttpApiError`] com envelope JSON `{ "code", "error", "message", ... }` e cabeçalhos
//!   `Content-Language` e `Vary: Accept-Language`.
//! - [`RequestLocale`]: extrator Axum que lê o [`Locale`] injetado pela camada
//!   [`LanguageEnforcementLayer`] (ou negocia diretamente a partir de `Accept-Language`).
//! - [`LanguageEnforcementLayer`]: camada Tower/Axum que injeta [`Locale`] na requisição,
//!   garante `Content-Language` e `Vary: Accept-Language` em todas as respostas de erro
//!   (`4xx`/`5xx`), localiza rejeições de framework (como JSON inválido, `404` e `405`),
//!   e nunca altera `Content-Type` nem o corpo de respostas de sucesso `2xx`.

use arkhe_l10n::Locale;
use axum::extract::{FromRequestParts, Request};
use axum::http::header::{HeaderName, HeaderValue, CONTENT_LANGUAGE, CONTENT_TYPE, VARY};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{Map, Value};
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use tower_layer::Layer;
use tower_service::Service;

/// Resolve o idioma negociado a partir do cabeçalho `Accept-Language` (padrão `pt-BR`).
pub fn resolve_locale(headers: &HeaderMap) -> Locale {
    let raw = headers.get("accept-language").and_then(|v| v.to_str().ok());
    Locale::from_accept_language(raw)
}

/// Aplica os cabeçalhos padrão de idioma (`Content-Language` e `Vary: Accept-Language`).
pub fn apply_language_headers(headers: &mut HeaderMap, locale: Locale) {
    if !headers.contains_key(CONTENT_LANGUAGE) {
        headers.insert(CONTENT_LANGUAGE, HeaderValue::from_static(locale.as_str()));
    }
    match headers.get(VARY).and_then(|v| v.to_str().ok()) {
        Some(existing)
            if existing
                .split(',')
                .any(|p| p.trim().eq_ignore_ascii_case("accept-language")) => {}
        Some(existing) if !existing.trim().is_empty() => {
            if let Ok(merged) = HeaderValue::from_str(&format!("{existing}, Accept-Language")) {
                headers.insert(VARY, merged);
            }
        }
        _ => {
            headers.insert(VARY, HeaderValue::from_static("Accept-Language"));
        }
    }
}

/// Extrator Axum para o [`Locale`] negociado na requisição.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestLocale(pub Locale);

impl RequestLocale {
    pub const fn locale(self) -> Locale {
        self.0
    }
}

impl<S> FromRequestParts<S> for RequestLocale
where
    S: Send + Sync,
{
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        if let Some(locale) = parts.extensions.get::<Locale>().copied() {
            return Ok(RequestLocale(locale));
        }
        Ok(RequestLocale(resolve_locale(&parts.headers)))
    }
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

/// Camada Tower/Axum que injeta [`Locale`] na requisição e garante `Content-Language` e
/// `Vary: Accept-Language` em todas as respostas de erro (`4xx`/`5xx`).
#[derive(Debug, Clone, Copy, Default)]
pub struct LanguageEnforcementLayer;

impl LanguageEnforcementLayer {
    pub const fn new() -> Self {
        Self
    }
}

impl<S> Layer<S> for LanguageEnforcementLayer {
    type Service = LanguageEnforcementService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        LanguageEnforcementService { inner }
    }
}

#[derive(Debug, Clone)]
pub struct LanguageEnforcementService<S> {
    inner: S,
}

fn default_error_key_for_status(status: StatusCode) -> (&'static str, &'static str) {
    match status {
        StatusCode::BAD_REQUEST => ("bad_request", "http.bad_request"),
        StatusCode::UNAUTHORIZED => ("unauthorized", "http.unauthorized"),
        StatusCode::FORBIDDEN => ("forbidden", "http.forbidden"),
        StatusCode::NOT_FOUND => ("not_found", "http.not_found"),
        StatusCode::METHOD_NOT_ALLOWED => ("method_not_allowed", "http.method_not_allowed"),
        StatusCode::PAYLOAD_TOO_LARGE => ("payload_too_large", "http.payload_too_large"),
        StatusCode::UNSUPPORTED_MEDIA_TYPE => {
            ("unsupported_media_type", "http.unsupported_media_type")
        }
        StatusCode::UNPROCESSABLE_ENTITY => ("unprocessable_entity", "http.unprocessable_entity"),
        StatusCode::NOT_IMPLEMENTED => ("not_implemented", "http.not_implemented"),
        StatusCode::BAD_GATEWAY => ("bad_gateway", "http.bad_gateway"),
        StatusCode::SERVICE_UNAVAILABLE => ("service_unavailable", "http.service_unavailable"),
        _ if status.is_client_error() => ("bad_request", "http.bad_request"),
        _ => ("internal_error", "http.internal_error"),
    }
}

impl<S> Service<Request> for LanguageEnforcementService<S>
where
    S: Service<Request, Response = Response> + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request) -> Self::Future {
        let locale = resolve_locale(req.headers());
        req.extensions_mut().insert(locale);
        req.extensions_mut().insert(RequestLocale(locale));
        let fut = self.inner.call(req);
        Box::pin(async move {
            let mut resp = fut.await?;
            let status = resp.status();
            if status.is_client_error() || status.is_server_error() {
                let is_json = resp
                    .headers()
                    .get(CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(|ct| ct.to_ascii_lowercase().contains("application/json"))
                    .unwrap_or(false);
                // Rejeições de framework (ex.: JSON inválido, 404, 405, 415) sem corpo JSON
                // localizado recebem envelope estruturado e cabeçalhos de idioma.
                if !is_json && !resp.headers().contains_key(CONTENT_LANGUAGE) {
                    let (code, key) = default_error_key_for_status(status);
                    let mut localized =
                        HttpApiError::new(status, locale, code, key).into_response();
                    // Preserva cabeçalhos auxiliares como Allow ou WWW-Authenticate.
                    for (name, val) in resp.headers() {
                        if name != CONTENT_TYPE
                            && name != CONTENT_LANGUAGE
                            && name != VARY
                            && name != axum::http::header::CONTENT_LENGTH
                            && !localized.headers().contains_key(name)
                        {
                            localized.headers_mut().insert(name.clone(), val.clone());
                        }
                    }
                    return Ok(localized);
                }
                apply_language_headers(resp.headers_mut(), locale);
            }
            Ok(resp)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::routing::{get, post};
    use axum::Router;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    #[derive(serde::Deserialize)]
    struct SamplePayload {
        #[allow(dead_code)]
        name: String,
    }

    #[tokio::test]
    async fn enforces_headers_on_errors_and_localizes_framework_rejections() {
        let app = Router::new()
            .route(
                "/ok",
                get(|RequestLocale(locale): RequestLocale| async move {
                    (
                        [(CONTENT_TYPE, "text/plain; version=0.0.4")],
                        format!("ok:{locale}"),
                    )
                }),
            )
            .route(
                "/submit",
                post(|Json(_payload): Json<SamplePayload>| async { StatusCode::OK }),
            )
            .layer(LanguageEnforcementLayer::new());

        // 2xx mantém Content-Type e corpo intactos
        let ok = app
            .clone()
            .oneshot(Request::get("/ok").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(
            ok.headers().get(CONTENT_TYPE).and_then(|v| v.to_str().ok()),
            Some("text/plain; version=0.0.4")
        );
        assert!(ok.headers().get(CONTENT_LANGUAGE).is_none());

        // Rejeição de JSON inválido recebe Content-Language: pt-BR e corpo localizado
        let bad_json = app
            .clone()
            .oneshot(
                Request::post("/submit")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from("{invalid"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_json.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            bad_json
                .headers()
                .get(CONTENT_LANGUAGE)
                .and_then(|v| v.to_str().ok()),
            Some("pt-BR")
        );
        assert_eq!(
            bad_json.headers().get(VARY).and_then(|v| v.to_str().ok()),
            Some("Accept-Language")
        );
        let body: Value =
            serde_json::from_slice(&bad_json.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(body["code"], "bad_request");
        assert_eq!(body["message"], "Requisição inválida.");

        // Accept-Language: en-US negocia inglês
        let not_found_en = app
            .oneshot(
                Request::get("/missing")
                    .header("accept-language", "en-US")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(not_found_en.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            not_found_en
                .headers()
                .get(CONTENT_LANGUAGE)
                .and_then(|v| v.to_str().ok()),
            Some("en-US")
        );
        let body_en: Value =
            serde_json::from_slice(&not_found_en.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(body_en["message"], "Not found.");
    }
}
