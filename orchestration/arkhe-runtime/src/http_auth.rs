//! Autenticação HTTP compartilhada, cache anti-replay de `jti` e middleware Axum do `arkhe-runtime`.
//!
//! Suporta verificação em tempo constante de tokens `Bearer` estáticos (quando
//! explicitamente habilitados via `allow_static_dev_token`) e verificação de
//! tokens delegados `v1.` assinados com HMAC-SHA256 (`delegation_key`), com
//! proteção anti-replay de `jti` e injeção de `Extension<AuthenticatedActor>`
//! nas rotas protegidas.

use crate::http_error::{resolve_locale, HttpApiError};
use arkhe_l10n::Locale;
use axum::{
    extract::{Request, State},
    http::{header, HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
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

/// Capacidade padrão máxima de entradas ativas no cache em memória de `jti`.
pub const DEFAULT_JTI_REPLAY_CACHE_CAPACITY: usize = 16_384;

/// Escopo HTTP exigido para mutações de calibração (`/v1/calibration/predictions`, `/outcomes`, `/pairs`).
pub const SCOPE_CALIBRATION_WRITE: &str = "calibration:write";
/// Escopo HTTP exigido para consultas e avaliações de calibração (`/v1/calibration/cohorts/*/snapshot`, `/assess`).
pub const SCOPE_CALIBRATION_READ: &str = "calibration:read";
/// Escopo HTTP exigido para execução dos motores cognitivos (`/v1/cognition/*`).
pub const SCOPE_COGNITION_EXECUTE: &str = "cognition:execute";
/// Escopo HTTP exigido para leitura de snapshots observacionais ACAL (`/v1/acal/snapshot`).
pub const SCOPE_ACAL_READ: &str = "acal:read";
/// Escopo HTTP estritamente observacional para ingestão de telemetria sem autoridade de prova.
pub const SCOPE_TELEMETRY_INGEST: &str = "telemetry:ingest";
/// Escopo HTTP explícito para escrita e promoção de evidência/prova epistêmica assinada.
pub const SCOPE_EVIDENCE_WRITE: &str = "evidence:write";
/// Escopos estritamente observacionais que jamais podem gravar nem promover recibos epistêmicos `tau`.
pub const OBSERVATIONAL_ONLY_SCOPES: &[&str] = &[SCOPE_ACAL_READ, SCOPE_TELEMETRY_INGEST];

/// Contrato de fronteira de escopo que segrega telemetria observacional (`acal:read` /
/// `telemetry:ingest`) da escrita e promoção de recibos epistêmicos assinados.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceWriteScope {
    /// Submissão de trabalho governado (`work:submit`), também satisfeita por `evidence:write`.
    WorkSubmit,
    /// Escrita e promoção de evidência epistêmica assinada (`evidence:write`), exigida ao
    /// persistir recibos originados de telemetria com `SignedHostTelemetryBundle` verificado.
    SignedEvidenceWrite,
}

impl EvidenceWriteScope {
    /// Retorna o identificador textual canônico do escopo exigido.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WorkSubmit => arkhe_runtime_client::RUNTIME_SCOPE_WORK_SUBMIT,
            Self::SignedEvidenceWrite => SCOPE_EVIDENCE_WRITE,
        }
    }

    /// Indica se o escopo textual pertence à classe estritamente observacional
    /// (`acal:read` ou `telemetry:ingest`), que jamais concede autoridade de prova.
    #[must_use]
    pub fn is_observational_only(scope: &str) -> bool {
        OBSERVATIONAL_ONLY_SCOPES.contains(&scope)
    }
}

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

/// Ator autenticado após validação HMAC delegada (`v1.*`) ou fallback estático de desenvolvimento,
/// injetado como `Extension<AuthenticatedActor>` pelo middleware Axum.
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

    /// Indica se o ator possui apenas escopos estritamente observacionais
    /// (`acal:read` / `telemetry:ingest`), sem qualquer autoridade de escrita de prova.
    #[must_use]
    pub fn is_observational_only(&self) -> bool {
        !self.scopes.is_empty()
            && self
                .scopes
                .iter()
                .all(|scope| EvidenceWriteScope::is_observational_only(scope))
    }

    /// Verifica se o ator detém o contrato de escrita de evidência exigido por `required`.
    #[must_use]
    pub fn has_evidence_write_scope(&self, required: EvidenceWriteScope) -> bool {
        match required {
            EvidenceWriteScope::WorkSubmit => {
                self.has_scope(arkhe_runtime_client::RUNTIME_SCOPE_WORK_SUBMIT)
                    || self.has_scope(SCOPE_EVIDENCE_WRITE)
            }
            EvidenceWriteScope::SignedEvidenceWrite => self.has_scope(SCOPE_EVIDENCE_WRITE),
        }
    }

    pub fn require_scope(&self, required_scope: &str, locale: Locale) -> Result<(), HttpApiError> {
        if !self.has_scope(required_scope) {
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
        Ok(())
    }

    /// Impõe a fronteira entre escopos observacionais (`acal:read` / `telemetry:ingest`)
    /// e escopos de escrita de evidência/prova (`work:submit` / `evidence:write`) em modo fail-closed.
    pub fn require_evidence_write_scope(
        &self,
        required: EvidenceWriteScope,
        locale: Locale,
    ) -> Result<(), HttpApiError> {
        if self.has_evidence_write_scope(required) {
            return Ok(());
        }
        let mut err = HttpApiError::new(
            StatusCode::FORBIDDEN,
            locale,
            "INSUFFICIENT_SCOPE",
            "http.error.AUTHORIZATION_REJECTED",
        )
        .with_field(
            "required_scope",
            serde_json::Value::String(required.as_str().to_string()),
        );
        if self.is_observational_only() {
            err = err.with_field(
                "scope_boundary",
                serde_json::Value::String("observational_only".to_string()),
            );
        }
        Err(err)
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
    pub jti_replay_cache: Option<&'a JtiReplayCache>,
}

/// Política de autenticação HTTP aplicada pelo middleware Axum.
///
/// Rejeita em modo fail-closed quando `allow_static_dev_token` é `false` e nenhum
/// token delegado `v1.` HMAC-SHA256 válido é fornecido.
#[derive(Debug, Clone)]
pub struct HttpAuthConfig {
    pub static_token: String,
    pub static_actor: String,
    pub allow_static_dev_token: bool,
    pub delegation_key: Option<Vec<u8>>,
    pub jti_replay_cache: Arc<JtiReplayCache>,
}

impl HttpAuthConfig {
    /// Política padrão para rotas standalone em desenvolvimento/teste (permite token estático).
    pub fn static_dev(token: impl Into<String>, actor: impl Into<String>) -> Self {
        Self {
            static_token: token.into(),
            static_actor: actor.into(),
            allow_static_dev_token: true,
            delegation_key: None,
            jti_replay_cache: Arc::new(JtiReplayCache::default()),
        }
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
            "CLOCK_UNAVAILABLE",
            "http.error.CLOCK_UNAVAILABLE",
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
        let Some(key) = policy
            .delegation_key
            .filter(|k| !k.is_empty() && !k.iter().all(u8::is_ascii_whitespace))
        else {
            return Err(unauthorized());
        };
        let now = current_unix_secs(locale)?;
        let claims = arkhe_runtime_client::verify_delegated_runtime_token(token, key, now)
            .map_err(|_| unauthorized())?;
        if let Some(cache) = policy.jti_replay_cache {
            cache
                .check_and_insert(&claims.jti, claims.exp, now)
                .map_err(|_| unauthorized())?;
        }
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
            scopes: vec![
                arkhe_runtime_client::RUNTIME_SCOPE_WORK_SUBMIT.into(),
                arkhe_runtime_client::RUNTIME_SCOPE_EVIDENCE_READ.into(),
                SCOPE_EVIDENCE_WRITE.into(),
                SCOPE_CALIBRATION_WRITE.into(),
                SCOPE_CALIBRATION_READ.into(),
                SCOPE_COGNITION_EXECUTE.into(),
                SCOPE_ACAL_READ.into(),
            ],
            issuer: "static-dev-token".into(),
            jti: "static-dev".into(),
        });
    }

    Err(unauthorized())
}

/// Verifica token `Bearer` HMAC delegado (`v1.*`) ou, quando `allow_static_dev_token`
/// está habilitado, token `Bearer` estático em tempo constante.
pub fn verify_delegated_or_dev_token(
    headers: &HeaderMap,
    delegation_key: Option<&[u8]>,
    static_dev_token: &str,
    static_dev_actor: &str,
    allow_static_dev_token: bool,
    locale: Locale,
) -> Result<AuthenticatedActor, HttpApiError> {
    authenticate_delegated_bearer(
        headers,
        DelegatedAuthPolicy {
            delegation_key,
            allow_static_dev_token,
            static_token: static_dev_token,
            static_actor: static_dev_actor,
            jti_replay_cache: None,
        },
        locale,
    )
}

/// Autentica os cabeçalhos HTTP conforme `HttpAuthConfig` e retorna o [`AuthenticatedActor`].
pub fn authenticate_headers(
    headers: &HeaderMap,
    config: &HttpAuthConfig,
    locale: Locale,
) -> Result<AuthenticatedActor, HttpApiError> {
    authenticate_delegated_bearer(
        headers,
        DelegatedAuthPolicy {
            delegation_key: config.delegation_key.as_deref(),
            allow_static_dev_token: config.allow_static_dev_token,
            static_token: &config.static_token,
            static_actor: &config.static_actor,
            jti_replay_cache: Some(&config.jti_replay_cache),
        },
        locale,
    )
}

/// Middleware Axum que aplica `HttpAuthConfig`, rejeita credenciais inválidas em modo
/// fail-closed e injeta `Extension<AuthenticatedActor>` na requisição.
pub async fn auth_middleware(
    State(config): State<Arc<HttpAuthConfig>>,
    mut request: Request,
    next: Next,
) -> Response {
    let locale = resolve_locale(request.headers());
    match authenticate_headers(request.headers(), &config, locale) {
        Ok(actor) => {
            request.extensions_mut().insert(actor);
            next.run(request).await
        }
        Err(err) => err.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        auth_middleware, authenticate_headers, verify_bearer_token, AuthenticatedActor,
        HttpAuthConfig, JtiReplayCache,
    };
    use arkhe_l10n::Locale;
    use axum::{
        body::{to_bytes, Body},
        extract::Extension,
        http::{
            header::{HeaderValue, AUTHORIZATION},
            HeaderMap, Request, StatusCode,
        },
        middleware::from_fn_with_state,
        routing::get,
        Router,
    };
    use std::sync::Arc;
    use tower::ServiceExt;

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
            jti_replay_cache: None,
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
            jti_replay_cache: None,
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
            jti_replay_cache: None,
        };
        let dev_actor = authenticate_delegated_bearer(
            &headers_with_auth("Bearer static-dev-token"),
            policy_dev,
            Locale::PtBr,
        )
        .expect("token estático deve ser aceito quando allow_static_dev_token=true");
        assert_eq!(dev_actor.actor, "dev-actor");
    }

    #[test]
    fn delegated_hmac_token_accepted_and_static_dev_token_gated() {
        use super::{verify_delegated_or_dev_token, HttpAuthPolicy};
        use arkhe_l10n::Locale;
        use arkhe_runtime_client::{sign_delegated_runtime_token, DelegatedRuntimeTokenClaims};
        use std::time::{SystemTime, UNIX_EPOCH};

        let key = b"unit-test-delegated-hmac-key-32bytes";
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let delegated = sign_delegated_runtime_token(
            &DelegatedRuntimeTokenClaims {
                tenant_id: "tenant-unit".into(),
                iss: "arkhe-mcp".into(),
                aud: "arkhe-runtime".into(),
                scope: "cognition:write".into(),
                iat: now - 5,
                exp: now + 60,
                jti: "jti-unit-1".into(),
            },
            key,
        )
        .unwrap();

        let headers = headers_with_auth(&format!("Bearer {delegated}"));
        let actor = verify_delegated_or_dev_token(
            &headers,
            Some(key),
            "static-dev",
            "dev-actor",
            false,
            Locale::PtBr,
        )
        .expect("valid v1.* delegated HMAC token must succeed");
        assert_eq!(actor.actor, "tenant-unit");

        // Static dev token must be rejected when allow_static_dev_token=false.
        let static_headers = headers_with_auth("Bearer static-dev");
        assert!(verify_delegated_or_dev_token(
            &static_headers,
            Some(key),
            "static-dev",
            "dev-actor",
            false,
            Locale::PtBr,
        )
        .is_err());

        // Static dev token must be accepted when allow_static_dev_token=true.
        let dev_actor = verify_delegated_or_dev_token(
            &static_headers,
            None,
            "static-dev",
            "dev-actor",
            true,
            Locale::PtBr,
        )
        .expect("static dev token must succeed when allow_static_dev_token=true");
        assert_eq!(dev_actor.actor, "dev-actor");

        // Policy fail-closed check.
        assert!(!HttpAuthPolicy {
            delegation_key: None,
            static_dev_token: "static-dev".into(),
            static_dev_actor: "dev-actor".into(),
            allow_static_dev_token: false,
        }
        .has_valid_credential());
        assert!(HttpAuthPolicy {
            delegation_key: Some(key.to_vec()),
            static_dev_token: String::new(),
            static_dev_actor: "dev-actor".into(),
            allow_static_dev_token: false,
        }
        .has_valid_credential());
    }

    #[tokio::test]
    async fn middleware_blocks_static_token_when_disabled_and_injects_delegated_actor() {
        let delegation_key = b"middleware-test-delegation-key-32b".to_vec();
        let config = Arc::new(HttpAuthConfig {
            static_token: "static-dev-secret".into(),
            static_actor: "dev-actor".into(),
            allow_static_dev_token: false,
            delegation_key: Some(delegation_key.clone()),
            jti_replay_cache: Arc::new(JtiReplayCache::default()),
        });

        let app = Router::new()
            .route(
                "/protected",
                get(|Extension(auth): Extension<AuthenticatedActor>| async move { auth.actor }),
            )
            .layer(from_fn_with_state(config.clone(), auth_middleware));

        // 1. Token estático bloqueado quando allow_static_dev_token == false
        let static_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/protected")
                    .header(AUTHORIZATION, "Bearer static-dev-secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(static_resp.status(), StatusCode::UNAUTHORIZED);
        let static_body: serde_json::Value =
            serde_json::from_slice(&to_bytes(static_resp.into_body(), 4096).await.unwrap())
                .unwrap();
        assert_eq!(static_body["code"], "AUTH_REQUIRED");

        // 2. Token delegado v1. HMAC-SHA256 injeta tenant_id como AuthenticatedActor
        let now = super::current_unix_secs(Locale::EnUs).unwrap();
        let claims = arkhe_runtime_client::DelegatedRuntimeTokenClaims {
            tenant_id: "tenant-delegated-42".into(),
            iss: "arkhe-provenance-mcp".into(),
            aud: arkhe_runtime_client::RUNTIME_TOKEN_AUDIENCE.into(),
            scope: "work:submit".into(),
            iat: now - 5,
            exp: now + 60,
            jti: "jti-middleware-42".into(),
        };
        let token =
            arkhe_runtime_client::sign_delegated_runtime_token(&claims, &delegation_key).unwrap();
        let delegated_resp = app
            .oneshot(
                Request::builder()
                    .uri("/protected")
                    .header(AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(delegated_resp.status(), StatusCode::OK);
        let actor_body = to_bytes(delegated_resp.into_body(), 4096).await.unwrap();
        assert_eq!(actor_body.as_ref(), b"tenant-delegated-42");

        // 3. authenticate_headers direto mantém mesma política fail-closed
        let static_headers = headers_with_auth("Bearer static-dev-secret");
        assert!(authenticate_headers(&static_headers, &config, Locale::PtBr).is_err());

        // 4. Token estático é aceito quando allow_static_dev_token == true e possui escopos padrão
        let dev_config = HttpAuthConfig::static_dev("static-dev-secret", "dev-actor");
        let dev_auth = authenticate_headers(&static_headers, &dev_config, Locale::PtBr)
            .expect("static token must authenticate when dev mode is enabled");
        assert_eq!(dev_auth.actor, "dev-actor");
        assert!(dev_auth.require_scope("work:submit", Locale::PtBr).is_ok());
        assert!(dev_auth
            .require_scope("evidence:read", Locale::PtBr)
            .is_ok());

        // 5. Replay do mesmo jti é rejeitado com 401 AUTH_REQUIRED e novo jti valida require_scope
        let replay_headers = headers_with_auth(&format!("Bearer {token}"));
        let replay_err = authenticate_headers(&replay_headers, &config, Locale::PtBr)
            .expect_err("replay do mesmo jti deve ser rejeitado");
        assert_eq!(replay_err.status, StatusCode::UNAUTHORIZED);
        assert_eq!(replay_err.code, "AUTH_REQUIRED");

        let fresh_claims = arkhe_runtime_client::DelegatedRuntimeTokenClaims {
            jti: "jti-middleware-43".into(),
            ..claims
        };
        let fresh_token =
            arkhe_runtime_client::sign_delegated_runtime_token(&fresh_claims, &delegation_key)
                .unwrap();
        let v1_headers = headers_with_auth(&format!("Bearer {fresh_token}"));
        let delegated_auth = authenticate_headers(&v1_headers, &config, Locale::PtBr)
            .expect("valid v1 delegated token must authenticate");
        assert!(delegated_auth
            .require_scope("work:submit", Locale::PtBr)
            .is_ok());
        let scope_err = delegated_auth
            .require_scope("evidence:read", Locale::PtBr)
            .expect_err("work:submit token must be rejected for evidence:read");
        assert_eq!(scope_err.status, StatusCode::FORBIDDEN);
        assert_eq!(scope_err.code, "INSUFFICIENT_SCOPE");
    }

    #[test]
    fn evidence_write_scope_segregates_observational_telemetry_from_signed_proof_writes() {
        use super::{
            EvidenceWriteScope, SCOPE_ACAL_READ, SCOPE_EVIDENCE_WRITE, SCOPE_TELEMETRY_INGEST,
        };

        assert!(EvidenceWriteScope::is_observational_only(SCOPE_ACAL_READ));
        assert!(EvidenceWriteScope::is_observational_only(
            SCOPE_TELEMETRY_INGEST
        ));
        assert!(!EvidenceWriteScope::is_observational_only(
            SCOPE_EVIDENCE_WRITE
        ));
        assert!(!EvidenceWriteScope::is_observational_only(
            arkhe_runtime_client::RUNTIME_SCOPE_WORK_SUBMIT
        ));

        for scopes in [
            vec![SCOPE_ACAL_READ.to_string()],
            vec![SCOPE_TELEMETRY_INGEST.to_string()],
            vec![
                SCOPE_ACAL_READ.to_string(),
                SCOPE_TELEMETRY_INGEST.to_string(),
            ],
        ] {
            let actor = AuthenticatedActor {
                actor: "obs-collector".into(),
                scopes,
                issuer: "arkhe-control-plane".into(),
                jti: "jti-obs-1".into(),
            };
            assert!(actor.is_observational_only());
            assert!(!actor.has_evidence_write_scope(EvidenceWriteScope::WorkSubmit));
            assert!(!actor.has_evidence_write_scope(EvidenceWriteScope::SignedEvidenceWrite));

            let err_work = actor
                .require_evidence_write_scope(EvidenceWriteScope::WorkSubmit, Locale::PtBr)
                .expect_err("escopo observacional não pode submeter trabalho");
            assert_eq!(err_work.status, StatusCode::FORBIDDEN);
            assert_eq!(err_work.code, "INSUFFICIENT_SCOPE");

            let err_signed = actor
                .require_evidence_write_scope(EvidenceWriteScope::SignedEvidenceWrite, Locale::PtBr)
                .expect_err("escopo observacional não pode gravar evidência assinada");
            assert_eq!(err_signed.status, StatusCode::FORBIDDEN);
            assert_eq!(err_signed.code, "INSUFFICIENT_SCOPE");
        }

        let work_only = AuthenticatedActor {
            actor: "worker-submit".into(),
            scopes: vec![arkhe_runtime_client::RUNTIME_SCOPE_WORK_SUBMIT.to_string()],
            issuer: "arkhe-control-plane".into(),
            jti: "jti-work-1".into(),
        };
        assert!(!work_only.is_observational_only());
        assert!(work_only
            .require_evidence_write_scope(EvidenceWriteScope::WorkSubmit, Locale::PtBr)
            .is_ok());
        assert!(work_only
            .require_evidence_write_scope(EvidenceWriteScope::SignedEvidenceWrite, Locale::PtBr)
            .is_err());

        let proof_writer = AuthenticatedActor {
            actor: "proof-writer".into(),
            scopes: vec![SCOPE_EVIDENCE_WRITE.to_string()],
            issuer: "arkhe-control-plane".into(),
            jti: "jti-proof-1".into(),
        };
        assert!(!proof_writer.is_observational_only());
        assert!(proof_writer
            .require_evidence_write_scope(EvidenceWriteScope::WorkSubmit, Locale::PtBr)
            .is_ok());
        assert!(proof_writer
            .require_evidence_write_scope(EvidenceWriteScope::SignedEvidenceWrite, Locale::PtBr)
            .is_ok());
    }
}
