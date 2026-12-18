//! Auxiliar compartilhado de verificação de token `Bearer` em tempo constante e
//! política unificada de autenticação HTTP (token estático de desenvolvimento e
//! tokens delegados `v1.` HMAC-SHA256).
//!
//! Rejeita tokens esperados vazios ou compostos apenas por espaços em branco em modo
//! fail-closed e compara os bytes do token usando `subtle::ConstantTimeEq`.

use crate::http_error::HttpApiError;
use arkhe_l10n::Locale;
use axum::http::{header, HeaderMap, StatusCode};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

/// Ator autenticado extraído de uma requisição HTTP `Bearer`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedActor {
    pub actor: String,
    pub scopes: Vec<String>,
    pub issuer: String,
    pub jti: String,
}

impl AuthenticatedActor {
    /// Verifica se o ator possui exatamente o escopo exigido.
    pub fn has_scope(&self, required_scope: &str) -> bool {
        self.scopes.iter().any(|scope| scope == required_scope)
    }
}

/// Política unificada de autenticação HTTP do `arkhe-runtime`.
///
/// Quando `allow_static_dev_token` é `false` (modo produção), tokens estáticos são
/// sempre rejeitados em modo fail-closed e apenas tokens delegados `v1.` assinados
/// com HMAC-SHA256 por `delegation_key` são aceitos.
#[derive(Debug, Clone, Copy)]
pub struct RuntimeAuthPolicy<'a> {
    pub static_token: &'a str,
    pub default_actor: &'a str,
    pub allow_static_dev_token: bool,
    pub delegation_key: Option<&'a [u8]>,
}

fn current_unix_secs(locale: Locale) -> Result<i64, HttpApiError> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| {
            HttpApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "CLOCK_UNAVAILABLE",
                "http.error.CLOCK_UNAVAILABLE",
            )
        })?
        .as_secs();
    i64::try_from(secs).map_err(|_| {
        HttpApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "CLOCK_OVERFLOW",
            "http.error.CLOCK_OVERFLOW",
        )
    })
}

/// Autentica uma requisição HTTP `Authorization: Bearer <token>` seguindo [`RuntimeAuthPolicy`].
///
/// - Tokens com prefixo `v1.` são validados via HMAC-SHA256 usando `policy.delegation_key`
///   e retornam `claims.tenant_id` como ator autenticado.
/// - Demais tokens só são aceitos quando `policy.allow_static_dev_token` é `true` e
///   correspondem em tempo constante a `policy.static_token`.
pub fn authenticate_bearer_request(
    headers: &HeaderMap,
    policy: &RuntimeAuthPolicy<'_>,
    locale: Locale,
) -> Result<AuthenticatedActor, HttpApiError> {
    let unauthorized = || {
        HttpApiError::new(
            StatusCode::UNAUTHORIZED,
            locale,
            "AUTH_REQUIRED",
            "http.error.AUTH_REQUIRED",
        )
    };
    let Some(token) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|v| !v.is_empty())
    else {
        return Err(unauthorized());
    };

    if token.starts_with("v1.") {
        let Some(key) = policy.delegation_key.filter(|k| !k.is_empty()) else {
            return Err(unauthorized());
        };
        let now = current_unix_secs(locale)?;
        let claims = arkhe_runtime_client::verify_delegated_runtime_token(token, key, now)
            .map_err(|_| unauthorized())?;
        let scopes = claims.scope.split_whitespace().map(str::to_owned).collect();
        return Ok(AuthenticatedActor {
            actor: claims.tenant_id,
            scopes,
            issuer: claims.iss,
            jti: claims.jti,
        });
    }

    if policy.allow_static_dev_token && verify_bearer_token(headers, policy.static_token) {
        return Ok(AuthenticatedActor {
            actor: policy.default_actor.to_owned(),
            scopes: vec!["work:submit".into(), "evidence:read".into()],
            issuer: "static-dev-token".into(),
            jti: "static-dev".into(),
        });
    }

    Err(unauthorized())
}

/// Autentica uma requisição HTTP `Authorization: Bearer <token>` seguindo [`RuntimeAuthPolicy`]
/// e exige que o ator possua `required_scope`, retornando `403 INSUFFICIENT_SCOPE` caso contrário.
pub fn authenticate_bearer_request_with_scope(
    headers: &HeaderMap,
    policy: &RuntimeAuthPolicy<'_>,
    locale: Locale,
    required_scope: &str,
) -> Result<AuthenticatedActor, HttpApiError> {
    let auth = authenticate_bearer_request(headers, policy, locale)?;
    if !auth.has_scope(required_scope) {
        return Err(HttpApiError::new(
            StatusCode::FORBIDDEN,
            locale,
            "INSUFFICIENT_SCOPE",
            "http.error.AUTHORIZATION_REJECTED",
        )
        .with_field(
            "required_scope",
            serde_json::Value::String(required_scope.to_string()),
        ));
    }
    Ok(auth)
}

/// Verifica o cabeçalho HTTP `Authorization: Bearer <token>` em tempo constante.
///
/// Retorna `false` imediatamente (fail-closed) quando `expected_token` está vazio ou
/// contém apenas espaços em branco, antes mesmo de inspecionar o cabeçalho `Authorization`.
pub fn verify_bearer_token(headers: &HeaderMap, expected_token: &str) -> bool {
    if expected_token.trim().is_empty() {
        return false;
    }
    let Some(raw) = headers.get(header::AUTHORIZATION) else {
        return false;
    };
    let Ok(header_str) = raw.to_str() else {
        return false;
    };
    let Some(provided) = header_str.strip_prefix("Bearer ") else {
        return false;
    };
    provided.len() == expected_token.len()
        && bool::from(provided.as_bytes().ct_eq(expected_token.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::verify_bearer_token;
    use axum::http::header::{HeaderValue, AUTHORIZATION};
    use axum::http::HeaderMap;

    fn headers_with_auth(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_str(value).unwrap());
        headers
    }

    #[test]
    fn accepts_matching_bearer_token() {
        let headers = headers_with_auth("Bearer super-secret-token");
        assert!(verify_bearer_token(&headers, "super-secret-token"));
    }

    #[test]
    fn rejects_mismatched_and_different_length_tokens() {
        let headers = headers_with_auth("Bearer super-secret-tokeX");
        assert!(!verify_bearer_token(&headers, "super-secret-token"));

        let shorter = headers_with_auth("Bearer short");
        assert!(!verify_bearer_token(&shorter, "super-secret-token"));
    }

    #[test]
    fn rejects_missing_malformed_or_non_utf8_authorization_header() {
        assert!(!verify_bearer_token(&HeaderMap::new(), "secret"));

        let wrong_scheme = headers_with_auth("Basic secret");
        assert!(!verify_bearer_token(&wrong_scheme, "secret"));

        let lowercase_scheme = headers_with_auth("bearer secret");
        assert!(!verify_bearer_token(&lowercase_scheme, "secret"));

        let mut non_utf8 = HeaderMap::new();
        non_utf8.insert(
            AUTHORIZATION,
            HeaderValue::from_bytes(b"Bearer \xff").unwrap(),
        );
        assert!(!verify_bearer_token(&non_utf8, "secret"));
    }

    #[test]
    fn rejects_empty_or_whitespace_only_expected_token_fail_closed() {
        let empty_bearer = headers_with_auth("Bearer ");
        assert!(!verify_bearer_token(&empty_bearer, ""));
        assert!(!verify_bearer_token(&HeaderMap::new(), ""));

        let space_bearer = headers_with_auth("Bearer    ");
        assert!(!verify_bearer_token(&space_bearer, "   "));

        let tab_bearer = headers_with_auth("Bearer \t");
        assert!(!verify_bearer_token(&tab_bearer, "\t"));
    }

    #[test]
    fn authenticate_bearer_request_enforces_static_dev_policy_and_delegated_hmac() {
        use super::{authenticate_bearer_request, current_unix_secs, RuntimeAuthPolicy};
        use arkhe_l10n::Locale;
        use axum::http::StatusCode;

        let key = b"unit-test-delegation-secret-32b!";
        let now = current_unix_secs(Locale::PtBr).unwrap();
        let claims = arkhe_runtime_client::DelegatedRuntimeTokenClaims {
            tenant_id: "tenant-unit-01".into(),
            iss: "arkhe-provenance-mcp".into(),
            aud: arkhe_runtime_client::RUNTIME_TOKEN_AUDIENCE.into(),
            scope: "work:submit".into(),
            iat: now - 5,
            exp: now + 60,
            jti: "jti-unit-1".into(),
        };
        let valid_v1 = arkhe_runtime_client::sign_delegated_runtime_token(&claims, key).unwrap();

        let strict_policy = RuntimeAuthPolicy {
            static_token: "dev-static-token",
            default_actor: "dev-actor",
            allow_static_dev_token: false,
            delegation_key: Some(key),
        };

        // Static token rejected when allow_static_dev_token is false
        let static_headers = headers_with_auth("Bearer dev-static-token");
        let err = authenticate_bearer_request(&static_headers, &strict_policy, Locale::PtBr)
            .expect_err("static token must be rejected when dev mode is disabled");
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        assert_eq!(err.code, "AUTH_REQUIRED");

        // Delegated v1. token accepted and yields tenant_id as actor
        let v1_headers = headers_with_auth(&format!("Bearer {valid_v1}"));
        let auth = authenticate_bearer_request(&v1_headers, &strict_policy, Locale::PtBr)
            .expect("valid v1 delegated token must authenticate");
        assert_eq!(auth.actor, "tenant-unit-01");

        // Static token accepted when allow_static_dev_token is true
        let dev_policy = RuntimeAuthPolicy {
            allow_static_dev_token: true,
            ..strict_policy
        };
        let dev_auth = authenticate_bearer_request(&static_headers, &dev_policy, Locale::PtBr)
            .expect("static token must authenticate when dev mode is enabled");
        assert_eq!(dev_auth.actor, "dev-actor");
        assert!(dev_auth.has_scope("work:submit"));
        assert!(dev_auth.has_scope("evidence:read"));

        // Scope enforcement rejects missing scope with 403 INSUFFICIENT_SCOPE
        let scope_err = super::authenticate_bearer_request_with_scope(
            &v1_headers,
            &strict_policy,
            Locale::PtBr,
            "evidence:read",
        )
        .expect_err("work:submit token must be rejected for evidence:read");
        assert_eq!(scope_err.status, StatusCode::FORBIDDEN);
        assert_eq!(scope_err.code, "INSUFFICIENT_SCOPE");

        let scoped_auth = super::authenticate_bearer_request_with_scope(
            &v1_headers,
            &strict_policy,
            Locale::PtBr,
            "work:submit",
        )
        .expect("work:submit token must be accepted for work:submit");
        assert_eq!(scoped_auth.actor, "tenant-unit-01");
    }
}
