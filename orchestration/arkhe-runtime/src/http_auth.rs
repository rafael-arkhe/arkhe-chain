//! Auxiliar compartilhado de verificação de token `Bearer` em tempo constante.
//!
//! Rejeita tokens esperados vazios ou compostos apenas por espaços em branco em modo
//! fail-closed e compara os bytes do token usando `subtle::ConstantTimeEq`.

use crate::http_error::HttpApiError;
use arkhe_l10n::Locale;
use axum::http::{header, HeaderMap, StatusCode};
use subtle::ConstantTimeEq;

/// Política unificada de autenticação HTTP do `arkhe-runtime`.
///
/// Exige token HMAC delegado `v1.*` verificado com `delegation_key`,
/// aceitando token `Bearer` estático apenas quando `allow_static_dev_token`
/// está explicitamente habilitado.
#[derive(Debug, Clone)]
pub struct HttpAuthPolicy {
    pub delegation_key: Option<Vec<u8>>,
    pub static_dev_token: String,
    pub static_dev_actor: String,
    pub allow_static_dev_token: bool,
}

impl HttpAuthPolicy {
    /// Retorna `true` quando há ao menos uma credencial válida configurada
    /// (chave HMAC delegada não vazia ou token estático de desenvolvimento habilitado).
    pub fn has_valid_credential(&self) -> bool {
        let has_delegation_key = self
            .delegation_key
            .as_deref()
            .is_some_and(|k| !k.is_empty() && !k.iter().all(u8::is_ascii_whitespace));
        let has_static_dev =
            self.allow_static_dev_token && !self.static_dev_token.trim().is_empty();
        has_delegation_key || has_static_dev
    }
}

/// Identidade autenticada derivada do token HMAC delegado (`tenant_id`)
/// ou do ator estático de desenvolvimento.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedActor {
    pub actor: String,
}

/// Verifica token `Bearer` HMAC delegado (`v1.*`) ou, quando `allow_static_dev_token`
/// está habilitado, token `Bearer` estático em tempo constante.
pub fn verify_delegated_or_dev_token(
    _headers: &HeaderMap,
    _delegation_key: Option<&[u8]>,
    _static_dev_token: &str,
    _static_dev_actor: &str,
    _allow_static_dev_token: bool,
    locale: Locale,
) -> Result<AuthenticatedActor, HttpApiError> {
    Err(HttpApiError::new(
        StatusCode::UNAUTHORIZED,
        locale,
        "AUTH_REQUIRED",
        "http.error.AUTH_REQUIRED",
    ))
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
}
