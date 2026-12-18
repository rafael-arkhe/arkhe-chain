//! Auxiliar compartilhado de verificação de token `Bearer` em tempo constante.
//!
//! Rejeita tokens esperados vazios ou compostos apenas por espaços em branco em modo
//! fail-closed e compara os bytes do token usando `subtle::ConstantTimeEq`.

use crate::http_error::HttpApiError;
use arkhe_l10n::Locale;
use axum::http::{header, HeaderMap, StatusCode};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

/// Ator autenticado após validação HMAC delegada (`v1.*`) ou fallback estático de desenvolvimento.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedActor {
    pub actor: String,
    pub scopes: Vec<String>,
    pub issuer: String,
    pub jti: String,
}

impl AuthenticatedActor {
    pub fn has_scope(&self, required_scope: &str) -> bool {
        self.scopes.iter().any(|scope| scope == required_scope)
    }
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

/// Verifica o cabeçalho `Authorization: Bearer <token>` usando autenticação HMAC delegada (`v1.*`)
/// com fallback opcional controlado por `allow_static_dev_token`.
pub fn authenticate_delegated_bearer(
    headers: &HeaderMap,
    policy: DelegatedAuthPolicy<'_>,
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
            actor: policy.static_actor.to_string(),
            scopes: vec!["work:submit".into(), "evidence:read".into()],
            issuer: "static-dev-token".into(),
            jti: "static-dev".into(),
        });
    }

    Err(unauthorized())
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
    fn delegated_auth_accepts_valid_hmac_and_rejects_static_when_disabled() {
        use super::{authenticate_delegated_bearer, DelegatedAuthPolicy};
        use arkhe_l10n::Locale;
        use arkhe_runtime_client::{sign_delegated_runtime_token, DelegatedRuntimeTokenClaims};
        use std::time::{SystemTime, UNIX_EPOCH};

        let key = b"unit-test-delegation-secret-32bytes";
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let claims = DelegatedRuntimeTokenClaims {
            tenant_id: "tenant-hmac".into(),
            iss: "arkhe-control-plane".into(),
            aud: "arkhe-runtime".into(),
            scope: "cognition".into(),
            iat: now - 5,
            exp: now + 240,
            jti: "jti-unit-1".into(),
        };
        let token = sign_delegated_runtime_token(&claims, key).unwrap();

        let policy_strict = DelegatedAuthPolicy {
            delegation_key: Some(key),
            allow_static_dev_token: false,
            static_token: "static-dev-token",
            static_actor: "dev-actor",
        };
        let actor = authenticate_delegated_bearer(
            &headers_with_auth(&format!("Bearer {token}")),
            policy_strict,
            Locale::PtBr,
        )
        .expect("token HMAC delegado válido deve ser aceito");
        assert_eq!(actor.actor, "tenant-hmac");
        assert!(actor.has_scope("cognition"));
        assert_eq!(actor.issuer, "arkhe-control-plane");
        assert_eq!(actor.jti, "jti-unit-1");

        // Token estático deve ser rejeitado quando allow_static_dev_token=false.
        assert!(authenticate_delegated_bearer(
            &headers_with_auth("Bearer static-dev-token"),
            policy_strict,
            Locale::PtBr,
        )
        .is_err());

        // Sem delegation_key, token v1.* falha fechado.
        let policy_no_key = DelegatedAuthPolicy {
            delegation_key: None,
            allow_static_dev_token: false,
            static_token: "static-dev-token",
            static_actor: "dev-actor",
        };
        assert!(authenticate_delegated_bearer(
            &headers_with_auth(&format!("Bearer {token}")),
            policy_no_key,
            Locale::PtBr,
        )
        .is_err());

        // Com allow_static_dev_token=true, token estático é aceito.
        let policy_dev = DelegatedAuthPolicy {
            delegation_key: None,
            allow_static_dev_token: true,
            static_token: "static-dev-token",
            static_actor: "dev-actor",
        };
        let dev_actor = authenticate_delegated_bearer(
            &headers_with_auth("Bearer static-dev-token"),
            policy_dev,
            Locale::PtBr,
        )
        .expect("token estático deve ser aceito quando allow_static_dev_token=true");
        assert_eq!(dev_actor.actor, "dev-actor");
    }
}
