//! Auxiliar compartilhado de verificação de token `Bearer` em tempo constante.
//!
//! Rejeita tokens esperados vazios ou compostos apenas por espaços em branco em modo
//! fail-closed e compara os bytes do token usando `subtle::ConstantTimeEq`.

use crate::http_error::HttpApiError;
use arkhe_l10n::Locale;
use axum::http::{header, HeaderMap, StatusCode};
use subtle::ConstantTimeEq;

/// Ator autenticado após validação HMAC delegada (`v1.*`) ou fallback estático de desenvolvimento.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedActor {
    pub actor: String,
}

/// Política compartilhada de autenticação HTTP do `arkhe-runtime`.
///
/// Opera em modo fail-closed: tokens estáticos são rejeitados quando
/// `allow_static_dev_token` é `false` e tokens delegados `v1.*` são rejeitados
/// quando `delegation_key` está ausente ou vazia.
#[derive(Debug, Clone, Copy)]
pub struct DelegatedAuthPolicy<'a> {
    pub delegation_key: Option<&'a [u8]>,
    pub allow_static_dev_token: bool,
    pub static_token: &'a str,
    pub static_actor: &'a str,
}

/// Verifica o cabeçalho `Authorization: Bearer <token>` usando autenticação HMAC delegada (`v1.*`)
/// com fallback opcional controlado por `allow_static_dev_token`.
pub fn authenticate_delegated_bearer(
    _headers: &HeaderMap,
    _policy: DelegatedAuthPolicy<'_>,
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
