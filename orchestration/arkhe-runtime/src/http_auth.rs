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
    http::{header, HeaderMap, Method, StatusCode},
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
/// está explicitamente habilitado, sempre com `JtiReplayCache` e
/// `FencingEpochGuard` compartilhados.
#[derive(Debug, Clone)]
pub struct HttpAuthPolicy {
    pub delegation_key: Option<Vec<u8>>,
    pub static_dev_token: String,
    pub static_dev_actor: String,
    pub allow_static_dev_token: bool,
    pub jti_replay_cache: Arc<JtiReplayCache>,
    pub fencing_epoch_guard: Arc<FencingEpochGuard>,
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
/// Capacidade padrão máxima de atores rastreados na guarda monotônica de `fencing_epoch`.
pub const DEFAULT_FENCING_EPOCH_CAPACITY: usize = 16_384;
/// Cabeçalho HTTP que transporta o `fencing_epoch` monotônico (`u64 >= 1`) nas rotas mutáveis.
pub const HEADER_FENCING_EPOCH: &str = "x-arkhe-fencing-epoch";
/// Cabeçalho HTTP opcional que transporta o `commit_seq` monotônico (`u64`) associado ao `protocol_epoch`.
pub const HEADER_COMMIT_SEQ: &str = "x-arkhe-commit-seq";
/// Código de erro canônico retornado quando `commit_seq` regride dentro do mesmo `protocol_epoch`.
pub const ERR_STALE_COMMIT_SEQ: &str = "ERR_STALE_COMMIT_SEQ";

/// Tupla lógica monotônica `(protocol_epoch, commit_seq)` validada por [`FencingEpochGuard`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FencingTuple {
    pub protocol_epoch: u64,
    pub commit_seq: u64,
}

impl FencingTuple {
    /// Constrói uma [`FencingTuple`] validada exigindo `protocol_epoch >= 1`.
    pub fn new(protocol_epoch: u64, commit_seq: u64) -> Result<Self, FencingEpochError> {
        if protocol_epoch == 0 {
            return Err(FencingEpochError::InvalidHeader(
                "fencing_epoch deve ser maior ou igual a 1",
            ));
        }
        Ok(Self {
            protocol_epoch,
            commit_seq,
        })
    }
}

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

/// Erro emitido na validação monotônica da guarda de `fencing_epoch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FencingEpochError {
    /// Cabeçalho `X-Arkhe-Fencing-Epoch` ausente em rota mutável.
    MissingHeader,
    /// Cabeçalho `X-Arkhe-Fencing-Epoch` duplicado, vazio, não numérico ou zero.
    InvalidHeader(&'static str),
    /// Época apresentada é menor que a última época aceita para o ator.
    StaleEpoch {
        actor: String,
        presented: u64,
        last_accepted: u64,
    },
    /// Sequência de commit (`commit_seq`) apresentada é menor que a última aceita
    /// dentro do mesmo `protocol_epoch` para o ator (`ERR_STALE_COMMIT_SEQ`).
    StaleCommitSeq {
        actor: String,
        protocol_epoch: u64,
        presented_commit_seq: u64,
        last_accepted_commit_seq: u64,
    },
    /// Estado interno da guarda indisponível ou com capacidade esgotada (fail-closed).
    Unavailable(&'static str),
}

impl FencingEpochError {
    /// Retorna o código de erro de máquina estável associado a esta violação de fencing.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::MissingHeader | Self::InvalidHeader(_) => "FENCING_EPOCH_REQUIRED",
            Self::StaleEpoch { .. } => "STALE_FENCING_EPOCH",
            Self::StaleCommitSeq { .. } => ERR_STALE_COMMIT_SEQ,
            Self::Unavailable(_) => "FENCING_GUARD_UNAVAILABLE",
        }
    }
}

/// Guarda monotônica em memória para validação da tupla `(protocol_epoch, commit_seq)` por ator/tenant.
///
/// Opera em modo fail-closed: nunca remove entradas existentes ao atingir o teto
/// de capacidade (rejeita novos atores em vez de permitir rollback de época/sequência),
/// rejeita qualquer `protocol_epoch == 0`, rejeita `protocol_epoch` regressivo com
/// `StaleEpoch` e rejeita `commit_seq` regressivo dentro do mesmo `protocol_epoch`
/// com `StaleCommitSeq` (`ERR_STALE_COMMIT_SEQ`).
#[derive(Debug)]
pub struct FencingEpochGuard {
    inner: Mutex<HashMap<String, FencingTuple>>,
    max_entries: usize,
}

impl Default for FencingEpochGuard {
    fn default() -> Self {
        Self::new(DEFAULT_FENCING_EPOCH_CAPACITY)
    }
}

impl FencingEpochGuard {
    /// Cria uma nova guarda monotônica com teto explícito de atores rastreados.
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            max_entries: max_entries.max(1),
        }
    }

    /// Valida e avança monotonicamente o `fencing_epoch` aceito para `actor` com `commit_seq = 0`.
    ///
    /// Rejeita `fencing_epoch == 0`, `actor` vazio, qualquer época estritamente inferior à
    /// última aceita e qualquer tentativa de omitir `commit_seq` quando a mesma época já
    /// avançou `commit_seq > 0` (`ERR_STALE_COMMIT_SEQ`).
    pub fn check_and_advance(
        &self,
        actor: &str,
        fencing_epoch: u64,
    ) -> Result<(), FencingEpochError> {
        self.check_and_advance_tuple(
            actor,
            FencingTuple {
                protocol_epoch: fencing_epoch,
                commit_seq: 0,
            },
        )
    }

    /// Valida e avança monotonicamente a tupla `(protocol_epoch, commit_seq)` aceita para `actor`.
    ///
    /// - Rejeita `actor` vazio e `protocol_epoch == 0` com `InvalidHeader`.
    /// - Rejeita `protocol_epoch < last.protocol_epoch` com `StaleEpoch`.
    /// - Rejeita `protocol_epoch == last.protocol_epoch && commit_seq < last.commit_seq`
    ///   com `StaleCommitSeq` (`ERR_STALE_COMMIT_SEQ`).
    /// - Quando `protocol_epoch > last.protocol_epoch`, avança a época e define o novo piso de `commit_seq`.
    pub fn check_and_advance_tuple(
        &self,
        actor: &str,
        tuple: FencingTuple,
    ) -> Result<(), FencingEpochError> {
        let normalized = actor.trim();
        if normalized.is_empty() {
            return Err(FencingEpochError::InvalidHeader(
                "ator vazio para validação de fencing_epoch",
            ));
        }
        let validated = FencingTuple::new(tuple.protocol_epoch, tuple.commit_seq)?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| FencingEpochError::Unavailable("guarda de fencing_epoch indisponível"))?;
        if let Some(&last_accepted) = guard.get(normalized) {
            if validated.protocol_epoch < last_accepted.protocol_epoch {
                return Err(FencingEpochError::StaleEpoch {
                    actor: normalized.to_owned(),
                    presented: validated.protocol_epoch,
                    last_accepted: last_accepted.protocol_epoch,
                });
            }
            if validated.protocol_epoch == last_accepted.protocol_epoch
                && validated.commit_seq < last_accepted.commit_seq
            {
                return Err(FencingEpochError::StaleCommitSeq {
                    actor: normalized.to_owned(),
                    protocol_epoch: validated.protocol_epoch,
                    presented_commit_seq: validated.commit_seq,
                    last_accepted_commit_seq: last_accepted.commit_seq,
                });
            }
            if validated > last_accepted {
                guard.insert(normalized.to_owned(), validated);
            }
            return Ok(());
        }
        if guard.len() >= self.max_entries {
            return Err(FencingEpochError::Unavailable(
                "capacidade da guarda de fencing_epoch esgotada",
            ));
        }
        guard.insert(normalized.to_owned(), validated);
        Ok(())
    }

    /// Retorna a última época aceita para `actor`, se houver.
    #[must_use]
    pub fn last_epoch(&self, actor: &str) -> Option<u64> {
        self.last_tuple(actor).map(|t| t.protocol_epoch)
    }

    /// Retorna a última tupla `(protocol_epoch, commit_seq)` aceita para `actor`, se houver.
    #[must_use]
    pub fn last_tuple(&self, actor: &str) -> Option<FencingTuple> {
        let normalized = actor.trim();
        self.inner.lock().ok()?.get(normalized).copied()
    }

    /// Retorna a quantidade de atores rastreados na guarda.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.lock().map(|g| g.len()).unwrap_or(0)
    }

    /// Indica se a guarda não possui atores registrados.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Retorna `true` para qualquer método HTTP potencialmente mutável (fail-closed
/// para tudo que não seja `GET`, `HEAD` ou `OPTIONS`).
#[must_use]
pub fn is_mutating_http_method(method: &Method) -> bool {
    !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// Extrai e valida o cabeçalho `X-Arkhe-Fencing-Epoch` (`u64 >= 1`).
///
/// Rejeita cabeçalhos duplicados (mitigando header smuggling), não UTF-8,
/// vazios, não numéricos ou iguais a zero.
pub fn parse_fencing_epoch_header(headers: &HeaderMap) -> Result<Option<u64>, FencingEpochError> {
    let mut values = headers.get_all(HEADER_FENCING_EPOCH).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(FencingEpochError::InvalidHeader(
            "cabeçalho X-Arkhe-Fencing-Epoch duplicado",
        ));
    }
    let raw = first
        .to_str()
        .map_err(|_| FencingEpochError::InvalidHeader("X-Arkhe-Fencing-Epoch não UTF-8"))?
        .trim();
    if raw.is_empty() {
        return Err(FencingEpochError::InvalidHeader(
            "X-Arkhe-Fencing-Epoch vazio",
        ));
    }
    let parsed = raw
        .parse::<u64>()
        .map_err(|_| FencingEpochError::InvalidHeader("X-Arkhe-Fencing-Epoch inválido"))?;
    if parsed == 0 {
        return Err(FencingEpochError::InvalidHeader(
            "fencing_epoch deve ser maior ou igual a 1",
        ));
    }
    Ok(Some(parsed))
}

/// Extrai e valida o cabeçalho opcional `X-Arkhe-Commit-Seq` (`u64`).
///
/// Rejeita cabeçalhos duplicados, não UTF-8, vazios ou não numéricos em modo fail-closed.
pub fn parse_commit_seq_header(headers: &HeaderMap) -> Result<Option<u64>, FencingEpochError> {
    let mut values = headers.get_all(HEADER_COMMIT_SEQ).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(FencingEpochError::InvalidHeader(
            "cabeçalho X-Arkhe-Commit-Seq duplicado",
        ));
    }
    let raw = first
        .to_str()
        .map_err(|_| FencingEpochError::InvalidHeader("X-Arkhe-Commit-Seq não UTF-8"))?
        .trim();
    if raw.is_empty() {
        return Err(FencingEpochError::InvalidHeader("X-Arkhe-Commit-Seq vazio"));
    }
    let parsed = raw
        .parse::<u64>()
        .map_err(|_| FencingEpochError::InvalidHeader("X-Arkhe-Commit-Seq inválido"))?;
    Ok(Some(parsed))
}

/// Extrai e valida em conjunto os cabeçalhos `X-Arkhe-Fencing-Epoch` e `X-Arkhe-Commit-Seq`.
///
/// Falha fechado se `X-Arkhe-Commit-Seq` for enviado sem `X-Arkhe-Fencing-Epoch`.
pub fn parse_fencing_tuple_headers(
    headers: &HeaderMap,
) -> Result<Option<(FencingTuple, Option<u64>)>, FencingEpochError> {
    let epoch = parse_fencing_epoch_header(headers)?;
    let commit_seq = parse_commit_seq_header(headers)?;
    match (epoch, commit_seq) {
        (Some(protocol_epoch), explicit_seq) => Ok(Some((
            FencingTuple {
                protocol_epoch,
                commit_seq: explicit_seq.unwrap_or(0),
            },
            explicit_seq,
        ))),
        (None, Some(_)) => Err(FencingEpochError::InvalidHeader(
            "X-Arkhe-Commit-Seq exige X-Arkhe-Fencing-Epoch",
        )),
        (None, None) => Ok(None),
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
    pub fencing_epoch: Option<u64>,
    pub commit_seq: Option<u64>,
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
/// `allow_static_dev_token` é `false`, tokens delegados `v1.*` são rejeitados
/// quando `delegation_key` está ausente ou vazia, e tanto `jti_replay_cache`
/// quanto `fencing_epoch_guard` são obrigatórios (sem caminho de bypass `None`).
#[derive(Debug, Clone, Copy)]
pub struct DelegatedAuthPolicy<'a> {
    pub delegation_key: Option<&'a [u8]>,
    pub allow_static_dev_token: bool,
    pub static_token: &'a str,
    pub static_actor: &'a str,
    pub jti_replay_cache: &'a JtiReplayCache,
    pub fencing_epoch_guard: &'a FencingEpochGuard,
    pub require_fencing_epoch: bool,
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
    pub fencing_epoch_guard: Arc<FencingEpochGuard>,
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
            fencing_epoch_guard: Arc::new(FencingEpochGuard::default()),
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

fn map_fencing_epoch_error(err: FencingEpochError, locale: Locale) -> HttpApiError {
    match err {
        FencingEpochError::MissingHeader => HttpApiError::new(
            StatusCode::UNAUTHORIZED,
            locale,
            "FENCING_EPOCH_REQUIRED",
            "http.error.AUTH_REQUIRED",
        )
        .with_field(
            "header",
            serde_json::Value::String(HEADER_FENCING_EPOCH.into()),
        ),
        FencingEpochError::InvalidHeader(detail) => HttpApiError::new(
            StatusCode::UNAUTHORIZED,
            locale,
            "FENCING_EPOCH_REQUIRED",
            "http.error.AUTH_REQUIRED",
        )
        .with_field(
            "header",
            serde_json::Value::String(HEADER_FENCING_EPOCH.into()),
        )
        .with_field("detail", serde_json::Value::String(detail.into())),
        FencingEpochError::StaleEpoch {
            actor,
            presented,
            last_accepted,
        } => HttpApiError::new(
            StatusCode::CONFLICT,
            locale,
            "STALE_FENCING_EPOCH",
            "http.error.CONFLICTING_AUTHORITY",
        )
        .with_field("actor", serde_json::Value::String(actor))
        .with_field(
            "presented_fencing_epoch",
            serde_json::Value::Number(presented.into()),
        )
        .with_field(
            "last_accepted_fencing_epoch",
            serde_json::Value::Number(last_accepted.into()),
        ),
        FencingEpochError::StaleCommitSeq {
            actor,
            protocol_epoch,
            presented_commit_seq,
            last_accepted_commit_seq,
        } => HttpApiError::new(
            StatusCode::CONFLICT,
            locale,
            ERR_STALE_COMMIT_SEQ,
            "http.error.CONFLICTING_AUTHORITY",
        )
        .with_field("actor", serde_json::Value::String(actor))
        .with_field(
            "protocol_epoch",
            serde_json::Value::Number(protocol_epoch.into()),
        )
        .with_field(
            "presented_commit_seq",
            serde_json::Value::Number(presented_commit_seq.into()),
        )
        .with_field(
            "last_accepted_commit_seq",
            serde_json::Value::Number(last_accepted_commit_seq.into()),
        ),
        FencingEpochError::Unavailable(detail) => HttpApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "FENCING_GUARD_UNAVAILABLE",
            "http.error.AUTH_REQUIRED",
        )
        .with_field("detail", serde_json::Value::String(detail.into())),
    }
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
        let parsed_tuple =
            parse_fencing_tuple_headers(headers).map_err(|e| map_fencing_epoch_error(e, locale))?;
        if policy.require_fencing_epoch && parsed_tuple.is_none() {
            return Err(map_fencing_epoch_error(
                FencingEpochError::MissingHeader,
                locale,
            ));
        }
        // Verifica replay de jti ANTES de avançar a guarda de fencing_epoch para
        // garantir que um token retransmitido nunca consiga envenenar a época.
        policy
            .jti_replay_cache
            .check_and_insert(&claims.jti, claims.exp, now)
            .map_err(|_| unauthorized())?;
        if let Some((tuple, _)) = parsed_tuple {
            policy
                .fencing_epoch_guard
                .check_and_advance_tuple(&claims.tenant_id, tuple)
                .map_err(|e| map_fencing_epoch_error(e, locale))?;
        }
        let scopes = claims.scope.split_whitespace().map(str::to_owned).collect();
        return Ok(AuthenticatedActor {
            actor: claims.tenant_id,
            scopes,
            issuer: claims.iss,
            jti: claims.jti,
            fencing_epoch: parsed_tuple.map(|(t, _)| t.protocol_epoch),
            commit_seq: parsed_tuple.and_then(|(_, seq)| seq),
        });
    }

    if policy.allow_static_dev_token && verify_bearer_token(headers, policy.static_token) {
        let parsed_tuple =
            parse_fencing_tuple_headers(headers).map_err(|e| map_fencing_epoch_error(e, locale))?;
        if let Some((tuple, _)) = parsed_tuple {
            policy
                .fencing_epoch_guard
                .check_and_advance_tuple(policy.static_actor, tuple)
                .map_err(|e| map_fencing_epoch_error(e, locale))?;
        }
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
            fencing_epoch: parsed_tuple.map(|(t, _)| t.protocol_epoch),
            commit_seq: parsed_tuple.and_then(|(_, seq)| seq),
        });
    }

    Err(unauthorized())
}

/// Autentica os cabeçalhos HTTP conforme `HttpAuthConfig` e o método HTTP da requisição.
///
/// Para qualquer método HTTP mutável (`!GET/HEAD/OPTIONS`), exige `X-Arkhe-Fencing-Epoch`
/// monotônico em modo fail-closed além do cache anti-replay `JtiReplayCache`.
pub fn authenticate_headers_for_method(
    headers: &HeaderMap,
    method: &Method,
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
            jti_replay_cache: &config.jti_replay_cache,
            fencing_epoch_guard: &config.fencing_epoch_guard,
            require_fencing_epoch: is_mutating_http_method(method),
        },
        locale,
    )
}

/// Autentica os cabeçalhos HTTP conforme `HttpAuthConfig` (sem exigência de método mutável)
/// e retorna o [`AuthenticatedActor`].
pub fn authenticate_headers(
    headers: &HeaderMap,
    config: &HttpAuthConfig,
    locale: Locale,
) -> Result<AuthenticatedActor, HttpApiError> {
    authenticate_headers_for_method(headers, &Method::GET, config, locale)
}

/// Middleware Axum que aplica `HttpAuthConfig`, rejeita credenciais inválidas em modo
/// fail-closed e injeta `Extension<AuthenticatedActor>` na requisição.
pub async fn auth_middleware(
    State(config): State<Arc<HttpAuthConfig>>,
    mut request: Request,
    next: Next,
) -> Response {
    let locale = resolve_locale(request.headers());
    match authenticate_headers_for_method(request.headers(), request.method(), &config, locale) {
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
        auth_middleware, authenticate_headers, is_mutating_http_method, parse_fencing_epoch_header,
        verify_bearer_token, AuthenticatedActor, FencingEpochError, FencingEpochGuard,
        HttpAuthConfig, JtiReplayCache, HEADER_FENCING_EPOCH,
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
    fn fencing_epoch_guard_enforces_monotonicity_and_fail_closed_capacity() {
        let guard = FencingEpochGuard::new(1);
        assert!(guard.is_empty());

        assert!(matches!(
            guard.check_and_advance("tenant-a", 0),
            Err(FencingEpochError::InvalidHeader(_))
        ));
        assert!(matches!(
            guard.check_and_advance("   ", 1),
            Err(FencingEpochError::InvalidHeader(_))
        ));

        assert!(guard.check_and_advance("tenant-a", 5).is_ok());
        assert_eq!(guard.last_epoch("tenant-a"), Some(5));
        assert!(guard.check_and_advance("tenant-a", 5).is_ok());
        assert!(guard.check_and_advance("tenant-a", 6).is_ok());
        assert_eq!(guard.last_epoch("tenant-a"), Some(6));
        assert!(matches!(
            guard.check_and_advance("tenant-a", 5),
            Err(FencingEpochError::StaleEpoch {
                presented: 5,
                last_accepted: 6,
                ..
            })
        ));
        // Capacidade esgotada falha fechado sem remover tenant-a.
        assert!(matches!(
            guard.check_and_advance("tenant-b", 1),
            Err(FencingEpochError::Unavailable(_))
        ));
        assert_eq!(guard.last_epoch("tenant-a"), Some(6));
        assert_eq!(guard.len(), 1);
    }

    #[test]
    fn parse_fencing_epoch_header_rejects_duplicate_zero_and_malformed() {
        assert_eq!(parse_fencing_epoch_header(&HeaderMap::new()), Ok(None));

        let mut valid = HeaderMap::new();
        valid.insert(HEADER_FENCING_EPOCH, HeaderValue::from_static("42"));
        assert_eq!(parse_fencing_epoch_header(&valid), Ok(Some(42)));

        let mut zero = HeaderMap::new();
        zero.insert(HEADER_FENCING_EPOCH, HeaderValue::from_static("0"));
        assert!(matches!(
            parse_fencing_epoch_header(&zero),
            Err(FencingEpochError::InvalidHeader(_))
        ));

        let mut dup = HeaderMap::new();
        dup.append(HEADER_FENCING_EPOCH, HeaderValue::from_static("1"));
        dup.append(HEADER_FENCING_EPOCH, HeaderValue::from_static("2"));
        assert!(matches!(
            parse_fencing_epoch_header(&dup),
            Err(FencingEpochError::InvalidHeader(_))
        ));

        assert!(!is_mutating_http_method(&axum::http::Method::GET));
        assert!(!is_mutating_http_method(&axum::http::Method::HEAD));
        assert!(!is_mutating_http_method(&axum::http::Method::OPTIONS));
        assert!(is_mutating_http_method(&axum::http::Method::POST));
        assert!(is_mutating_http_method(&axum::http::Method::PUT));
        assert!(is_mutating_http_method(&axum::http::Method::PATCH));
        assert!(is_mutating_http_method(&axum::http::Method::DELETE));
    }

    #[test]
    fn delegated_auth_accepts_valid_hmac_and_rejects_static_when_disabled() {
        use super::{authenticate_delegated_bearer, DelegatedAuthPolicy, HttpAuthPolicy};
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
        let replay_cache = JtiReplayCache::default();
        let fencing_guard = FencingEpochGuard::default();

        let policy_strict = DelegatedAuthPolicy {
            delegation_key: Some(key),
            allow_static_dev_token: false,
            static_token: "static-dev-token",
            static_actor: "dev-actor",
            jti_replay_cache: &replay_cache,
            fencing_epoch_guard: &fencing_guard,
            require_fencing_epoch: false,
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

        // Replay do mesmo jti deve ser rejeitado pelo cache obrigatório.
        assert!(authenticate_delegated_bearer(
            &headers_with_auth(&format!("Bearer {token}")),
            policy_strict,
            Locale::PtBr,
        )
        .is_err());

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
            jti_replay_cache: &replay_cache,
            fencing_epoch_guard: &fencing_guard,
            require_fencing_epoch: false,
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
            jti_replay_cache: &replay_cache,
            fencing_epoch_guard: &fencing_guard,
            require_fencing_epoch: false,
        };
        let dev_actor = authenticate_delegated_bearer(
            &headers_with_auth("Bearer static-dev-token"),
            policy_dev,
            Locale::PtBr,
        )
        .expect("token estático deve ser aceito quando allow_static_dev_token=true");
        assert_eq!(dev_actor.actor, "dev-actor");

        // Verificação fail-closed de HttpAuthPolicy.
        assert!(!HttpAuthPolicy {
            delegation_key: None,
            static_dev_token: "static-dev".into(),
            static_dev_actor: "dev-actor".into(),
            allow_static_dev_token: false,
            jti_replay_cache: Arc::new(JtiReplayCache::default()),
            fencing_epoch_guard: Arc::new(FencingEpochGuard::default()),
        }
        .has_valid_credential());
        assert!(HttpAuthPolicy {
            delegation_key: Some(key.to_vec()),
            static_dev_token: String::new(),
            static_dev_actor: "dev-actor".into(),
            allow_static_dev_token: false,
            jti_replay_cache: Arc::new(JtiReplayCache::default()),
            fencing_epoch_guard: Arc::new(FencingEpochGuard::default()),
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
            fencing_epoch_guard: Arc::new(FencingEpochGuard::default()),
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
                fencing_epoch: None,
                commit_seq: None,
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
            fencing_epoch: None,
            commit_seq: None,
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
            fencing_epoch: None,
            commit_seq: None,
        };
        assert!(!proof_writer.is_observational_only());
        assert!(proof_writer
            .require_evidence_write_scope(EvidenceWriteScope::WorkSubmit, Locale::PtBr)
            .is_ok());
        assert!(proof_writer
            .require_evidence_write_scope(EvidenceWriteScope::SignedEvidenceWrite, Locale::PtBr)
            .is_ok());
    }

    #[test]
    fn fencing_epoch_guard_enforces_protocol_epoch_commit_seq_tuple_and_err_stale_commit_seq() {
        use super::{
            authenticate_headers_for_method, parse_fencing_tuple_headers, FencingTuple,
            ERR_STALE_COMMIT_SEQ, HEADER_COMMIT_SEQ,
        };
        use axum::http::Method;

        let guard = FencingEpochGuard::new(4);
        assert!(guard
            .check_and_advance_tuple(
                "tenant-tuple",
                FencingTuple {
                    protocol_epoch: 3,
                    commit_seq: 10,
                }
            )
            .is_ok());
        assert_eq!(
            guard.last_tuple("tenant-tuple"),
            Some(FencingTuple {
                protocol_epoch: 3,
                commit_seq: 10,
            })
        );

        // Regressão de commit_seq na mesma época falha com StaleCommitSeq / ERR_STALE_COMMIT_SEQ.
        let err = guard
            .check_and_advance_tuple(
                "tenant-tuple",
                FencingTuple {
                    protocol_epoch: 3,
                    commit_seq: 9,
                },
            )
            .expect_err("commit_seq regressivo na mesma época deve falhar");
        assert_eq!(err.code(), ERR_STALE_COMMIT_SEQ);
        assert_eq!(
            err,
            FencingEpochError::StaleCommitSeq {
                actor: "tenant-tuple".into(),
                protocol_epoch: 3,
                presented_commit_seq: 9,
                last_accepted_commit_seq: 10,
            }
        );

        // Omitir commit_seq (downgrade para 0) na mesma época também falha com ERR_STALE_COMMIT_SEQ.
        let downgrade = guard
            .check_and_advance("tenant-tuple", 3)
            .expect_err("downgrade de commit_seq para 0 na mesma época deve falhar");
        assert_eq!(downgrade.code(), ERR_STALE_COMMIT_SEQ);

        // Avanço de commit_seq na mesma época sucede; nova época redefine piso de commit_seq.
        assert!(guard
            .check_and_advance_tuple(
                "tenant-tuple",
                FencingTuple {
                    protocol_epoch: 3,
                    commit_seq: 11,
                }
            )
            .is_ok());
        assert!(guard
            .check_and_advance_tuple(
                "tenant-tuple",
                FencingTuple {
                    protocol_epoch: 4,
                    commit_seq: 1,
                }
            )
            .is_ok());
        assert_eq!(
            guard.last_tuple("tenant-tuple"),
            Some(FencingTuple {
                protocol_epoch: 4,
                commit_seq: 1,
            })
        );

        // X-Arkhe-Commit-Seq sem X-Arkhe-Fencing-Epoch falha fechado.
        let mut orphan_seq = HeaderMap::new();
        orphan_seq.insert(HEADER_COMMIT_SEQ, HeaderValue::from_static("5"));
        assert!(matches!(
            parse_fencing_tuple_headers(&orphan_seq),
            Err(FencingEpochError::InvalidHeader(_))
        ));

        // Fluxo HTTP mutável retorna 409 CONFLICT com código ERR_STALE_COMMIT_SEQ.
        let config = HttpAuthConfig::static_dev("dev-tuple-secret", "dev-tuple-actor");
        let mut first_headers = headers_with_auth("Bearer dev-tuple-secret");
        first_headers.insert(HEADER_FENCING_EPOCH, HeaderValue::from_static("7"));
        first_headers.insert(HEADER_COMMIT_SEQ, HeaderValue::from_static("20"));
        let actor =
            authenticate_headers_for_method(&first_headers, &Method::POST, &config, Locale::PtBr)
                .expect("tupla inicial (7, 20) deve ser aceita");
        assert_eq!(actor.fencing_epoch, Some(7));
        assert_eq!(actor.commit_seq, Some(20));

        let mut stale_headers = headers_with_auth("Bearer dev-tuple-secret");
        stale_headers.insert(HEADER_FENCING_EPOCH, HeaderValue::from_static("7"));
        stale_headers.insert(HEADER_COMMIT_SEQ, HeaderValue::from_static("19"));
        let http_err =
            authenticate_headers_for_method(&stale_headers, &Method::POST, &config, Locale::PtBr)
                .expect_err("commit_seq 19 < 20 na época 7 deve retornar 409 ERR_STALE_COMMIT_SEQ");
        assert_eq!(http_err.status, StatusCode::CONFLICT);
        assert_eq!(http_err.code, ERR_STALE_COMMIT_SEQ);
    }
}
