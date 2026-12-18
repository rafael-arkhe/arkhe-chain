//! Auxiliar compartilhado de verificação de token `Bearer` em tempo constante e cache anti-replay de `jti`.
//!
//! Rejeita tokens esperados vazios ou compostos apenas por espaços em branco em modo
//! fail-closed e compara os bytes do token usando `subtle::ConstantTimeEq`.

use axum::http::{header, HeaderMap};
use std::collections::HashMap;
use std::sync::Mutex;
use subtle::ConstantTimeEq;

/// Capacidade padrão máxima de entradas ativas no cache em memória de `jti`.
pub const DEFAULT_JTI_REPLAY_CACHE_CAPACITY: usize = 16_384;

/// Cache limitado em memória de identificadores `jti` com expiração por TTL para
/// mitigar ataques de replay de tokens delegados dentro da janela de validade.
#[derive(Debug)]
pub struct JtiReplayCache {
    inner: Mutex<HashMap<String, i64>>,
    max_entries: usize,
}

impl Default for JtiReplayCache {
    fn default() -> Self {
        Self::new(DEFAULT_JTI_REPLAY_CACHE_CAPACITY)
    }
}

impl JtiReplayCache {
    /// Cria um novo cache anti-replay com teto explícito de entradas.
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            max_entries: max_entries.max(1),
        }
    }

    /// Verifica se `jti` já foi consumido e, caso inédito, registra-o até `exp_unix`.
    pub fn check_and_insert(
        &self,
        jti: &str,
        exp_unix: i64,
        now_unix: i64,
    ) -> Result<(), &'static str> {
        let normalized = jti.trim();
        if normalized.is_empty() {
            return Err("jti do token delegado não pode ser vazio");
        }
        if exp_unix <= now_unix {
            return Err("token delegado expirado");
        }
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| "cache anti-replay de jti indisponível")?;
        guard.retain(|_, exp| *exp > now_unix);
        if guard.contains_key(normalized) {
            return Err("replay de jti detectado dentro da janela de TTL");
        }
        if guard.len() >= self.max_entries {
            if let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, exp)| *exp)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
        }
        guard.insert(normalized.to_owned(), exp_unix);
        Ok(())
    }

    /// Retorna o número atual de identificadores armazenados no cache.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.lock().map(|g| g.len()).unwrap_or(0)
    }

    /// Indica se o cache está vazio.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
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
    use super::{verify_bearer_token, JtiReplayCache};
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
    fn jti_replay_cache_rejects_replay_evicts_expired_and_enforces_capacity() {
        let cache = JtiReplayCache::new(2);
        let now = 1_700_000_000;

        assert!(cache.check_and_insert("jti-1", now + 60, now).is_ok());
        assert!(
            cache.check_and_insert("jti-1", now + 60, now + 10).is_err(),
            "replay do mesmo jti antes de exp deve ser rejeitado"
        );
        assert!(
            cache.check_and_insert("   ", now + 60, now).is_err(),
            "jti vazio deve ser rejeitado"
        );

        // Após a expiração de jti-1, entradas expiradas são removidas e o cache aceita novos itens
        assert!(cache.check_and_insert("jti-2", now + 120, now + 61).is_ok());
        assert_eq!(cache.len(), 1);

        // Teto de capacidade = 2 impede crescimento ilimitado de memória
        assert!(cache.check_and_insert("jti-3", now + 130, now + 62).is_ok());
        assert_eq!(cache.len(), 2);
        assert!(cache.check_and_insert("jti-4", now + 140, now + 63).is_ok());
        assert_eq!(cache.len(), 2);
    }
}
