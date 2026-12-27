//! Deterministic, immutable lexical index. No stemming or language model.
use crate::lgpd_retention::{
    ChunkRetentionMetadata, LgpdTombstoneStore, PiiRedactionPolicy, PiiRedactionReceipt,
    PiiSanitizer,
};
use async_trait::async_trait;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use unicode_normalization::UnicodeNormalization;

/// Comprimento padrão máximo de sequência para modelos cross-encoder.
pub const DEFAULT_RERANKER_MAX_SEQ_LEN: usize = 256;

/// Nome canônico do contador Prometheus de rejeições anti-chaff no RAG.
pub const METRIC_RAG_CHAFF_REJECTIONS_TOTAL: &str = "arkhe_rag_chaff_rejections_total";

/// Nome canônico do contador Prometheus de rejeições de segurança row-level no RAG.
pub const METRIC_RAG_SECURITY_REJECTIONS_TOTAL: &str = "arkhe_rag_security_rejections_total";

static RAG_SECURITY_REJECTIONS_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Retorna o valor acumulado do contador `arkhe_rag_security_rejections_total`.
pub fn rag_security_rejections_total() -> u64 {
    RAG_SECURITY_REJECTIONS_TOTAL.load(Ordering::Relaxed)
}

/// Nível hierárquico de classificação/clearance para isolamento row-level no RAG.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[repr(u8)]
pub enum ClearanceLevel {
    Public = 0,
    Internal = 1,
    Confidential = 2,
    Restricted = 3,
}

/// Erro fail-closed emitido quando o [`RetrievalSecurityContext`] é inválido.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecurityContextError {
    /// `tenant_id` ausente, vazio ou com espaços nas extremidades.
    InvalidTenantId,
    /// Papel vazio ou com espaços nas extremidades em `principal_roles`.
    InvalidPrincipalRole,
}

impl fmt::Display for SecurityContextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTenantId => write!(
                f,
                "FAIL_CLOSED: tenant_id obrigatório e sem espaços nas extremidades"
            ),
            Self::InvalidPrincipalRole => write!(
                f,
                "FAIL_CLOSED: principal_roles não pode conter papéis vazios ou com espaços"
            ),
        }
    }
}

impl std::error::Error for SecurityContextError {}

/// Contexto de segurança obrigatório para filtragem row-level fail-closed pós-recuperação no RAG.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RetrievalSecurityContext {
    pub tenant_id: String,
    pub principal_roles: BTreeSet<String>,
    pub clearance_level: ClearanceLevel,
    /// Relógio de referência em milissegundos (epoch Unix) para validação de TTL (`expires_at_ms`).
    #[serde(default)]
    pub now_ms: Option<u64>,
    /// Conjunto determinístico de `chunk_id` revogados (tombstones) bloqueados em modo fail-closed.
    #[serde(default)]
    pub tombstones: BTreeSet<String>,
}

impl RetrievalSecurityContext {
    /// Constrói um contexto de segurança validado em modo fail-closed.
    pub fn new(
        tenant_id: impl Into<String>,
        principal_roles: impl IntoIterator<Item = impl Into<String>>,
        clearance_level: ClearanceLevel,
    ) -> Result<Self, SecurityContextError> {
        let ctx = Self {
            tenant_id: tenant_id.into(),
            principal_roles: principal_roles.into_iter().map(Into::into).collect(),
            clearance_level,
            now_ms: None,
            tombstones: BTreeSet::new(),
        };
        ctx.validate()?;
        Ok(ctx)
    }

    /// Define o timestamp de referência (`now_ms`) para rejeitar chunks com `expires_at_ms <= now_ms`.
    pub fn with_now_ms(mut self, now_ms: u64) -> Self {
        self.now_ms = Some(now_ms);
        self
    }

    /// Define o conjunto de `chunk_id` revogados (tombstones) rejeitados em modo fail-closed.
    pub fn with_tombstones(mut self, tombstones: BTreeSet<String>) -> Self {
        self.tombstones = tombstones;
        self
    }

    /// Valida invariantes estruturais do contexto de segurança em modo fail-closed.
    pub fn validate(&self) -> Result<(), SecurityContextError> {
        let trimmed_tenant = self.tenant_id.trim();
        if trimmed_tenant.is_empty() || self.tenant_id != trimmed_tenant {
            RAG_SECURITY_REJECTIONS_TOTAL.fetch_add(1, Ordering::Relaxed);
            return Err(SecurityContextError::InvalidTenantId);
        }
        if self.principal_roles.iter().any(|role| {
            let trimmed = role.trim();
            trimmed.is_empty() || role != trimmed
        }) {
            RAG_SECURITY_REJECTIONS_TOTAL.fetch_add(1, Ordering::Relaxed);
            return Err(SecurityContextError::InvalidPrincipalRole);
        }
        Ok(())
    }

    /// Filtra candidatos pós-recuperação em modo fail-closed segundo tenant, clearance e papéis.
    pub fn filter_candidates(
        &self,
        candidates: &[RetrievedChunkCandidate],
    ) -> Result<SecurityFilterReport, SecurityContextError> {
        self.validate()?;

        let mut authorized = Vec::with_capacity(candidates.len());
        let mut rejections = Vec::new();

        let mut record_rejection = |chunk_id: &str, reason: ChunkRejectionReason| {
            RAG_SECURITY_REJECTIONS_TOTAL.fetch_add(1, Ordering::Relaxed);
            rejections.push(ChunkRejectionAudit {
                chunk_id: chunk_id.to_string(),
                reason,
            });
        };

        for candidate in candidates {
            let trimmed_id = candidate.chunk_id.trim();
            if trimmed_id.is_empty()
                || candidate.chunk_id != trimmed_id
                || !candidate.score.is_finite()
            {
                record_rejection(
                    &candidate.chunk_id,
                    ChunkRejectionReason::InvalidChunkMetadata,
                );
                continue;
            }

            let tenant_id = match candidate.tenant_id.as_deref() {
                None => {
                    record_rejection(&candidate.chunk_id, ChunkRejectionReason::MissingTenantId);
                    continue;
                }
                Some(raw) if raw.trim().is_empty() => {
                    record_rejection(&candidate.chunk_id, ChunkRejectionReason::MissingTenantId);
                    continue;
                }
                Some(raw) if raw != raw.trim() || raw != self.tenant_id => {
                    record_rejection(
                        &candidate.chunk_id,
                        ChunkRejectionReason::CrossTenantMismatch,
                    );
                    continue;
                }
                Some(raw) => raw,
            };

            let clearance_level = match candidate.clearance_level {
                None => {
                    record_rejection(
                        &candidate.chunk_id,
                        ChunkRejectionReason::MissingClearanceLevel,
                    );
                    continue;
                }
                Some(level) if level > self.clearance_level => {
                    record_rejection(
                        &candidate.chunk_id,
                        ChunkRejectionReason::InsufficientClearance,
                    );
                    continue;
                }
                Some(level) => level,
            };

            if !candidate.allowed_roles.is_empty() {
                if candidate.allowed_roles.iter().any(|role| {
                    let trimmed = role.trim();
                    trimmed.is_empty() || role != trimmed
                }) {
                    record_rejection(
                        &candidate.chunk_id,
                        ChunkRejectionReason::InvalidChunkMetadata,
                    );
                    continue;
                }
                if candidate.allowed_roles.is_disjoint(&self.principal_roles) {
                    record_rejection(&candidate.chunk_id, ChunkRejectionReason::InsufficientRole);
                    continue;
                }
            }

            if self.tombstones.contains(&candidate.chunk_id) {
                record_rejection(&candidate.chunk_id, ChunkRejectionReason::Tombstoned);
                continue;
            }

            if let Some(expires_at_ms) = candidate.expires_at_ms {
                let expired = match self.now_ms {
                    Some(now_ms) => expires_at_ms <= now_ms,
                    // Fail-closed: chunk com TTL explícito exige relógio `now_ms` no contexto.
                    None => true,
                };
                if expired {
                    record_rejection(&candidate.chunk_id, ChunkRejectionReason::ExpiredTtl);
                    continue;
                }
            }

            authorized.push(AuthorizedChunk {
                chunk_id: candidate.chunk_id.clone(),
                score: candidate.score,
                text: candidate.text.clone(),
                tenant_id: tenant_id.to_string(),
                clearance_level,
            });
        }

        Ok(SecurityFilterReport {
            authorized,
            rejections,
        })
    }
}

/// Chunk candidato retornado pelo estágio de recuperação antes da filtragem de segurança row-level.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct RetrievedChunkCandidate {
    pub chunk_id: String,
    pub score: f64,
    pub text: String,
    /// Identificador do tenant proprietário do chunk. `None` ou vazio é rejeitado em modo fail-closed.
    pub tenant_id: Option<String>,
    /// Classificação de clearance do chunk. `None` é rejeitado em modo fail-closed.
    pub clearance_level: Option<ClearanceLevel>,
    /// Papéis permitidos para leitura do chunk. Quando não vazio, exige interseção com `principal_roles`.
    pub allowed_roles: BTreeSet<String>,
    /// Timestamp de expiração em milissegundos (epoch Unix). Quando `Some(ts)` com `ts <= now_ms`,
    /// ou quando `now_ms` está ausente no contexto, o chunk é rejeitado em modo fail-closed.
    #[serde(default)]
    pub expires_at_ms: Option<u64>,
}

/// Chunk autorizado após filtragem row-level fail-closed por [`RetrievalSecurityContext`].
///
/// Os campos são privados para impedir construção direta fora do filtro de segurança.
#[derive(Debug, Clone, PartialEq)]
pub struct AuthorizedChunk {
    chunk_id: String,
    score: f64,
    text: String,
    tenant_id: String,
    clearance_level: ClearanceLevel,
}

impl AuthorizedChunk {
    pub fn chunk_id(&self) -> &str {
        &self.chunk_id
    }

    pub fn score(&self) -> f64 {
        self.score
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    pub fn clearance_level(&self) -> ClearanceLevel {
        self.clearance_level
    }
}

/// Motivo determinístico de descarte fail-closed durante a filtragem row-level pós-recuperação.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ChunkRejectionReason {
    MissingTenantId,
    CrossTenantMismatch,
    MissingClearanceLevel,
    InsufficientClearance,
    InsufficientRole,
    InvalidChunkMetadata,
    ExpiredTtl,
    Tombstoned,
}

/// Registro de auditoria emitido para cada chunk descartado pelo filtro de segurança.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ChunkRejectionAudit {
    pub chunk_id: String,
    pub reason: ChunkRejectionReason,
}

/// Resultado da filtragem row-level fail-closed com chunks autorizados e trilha de rejeições.
#[derive(Debug, Clone, PartialEq)]
pub struct SecurityFilterReport {
    pub authorized: Vec<AuthorizedChunk>,
    pub rejections: Vec<ChunkRejectionAudit>,
}

/// Filtra chunks candidatos pós-recuperação exigindo [`RetrievalSecurityContext`] válido.
pub fn filter_authorized_chunks(
    context: &RetrievalSecurityContext,
    candidates: &[RetrievedChunkCandidate],
) -> Result<SecurityFilterReport, SecurityContextError> {
    context.filter_candidates(candidates)
}

/// Política determinística de admissão anti-chaff e anti-duplicação por tenant.
#[derive(Debug, Clone, PartialEq)]
pub struct TenantIngestionPolicy {
    /// Cota máxima de chunks admitidos por tenant na janela atual.
    pub max_chunks_per_window: usize,
    /// Limite máximo de chunks duplicados/quase-duplicados permitidos por tenant.
    pub max_duplicate_chunks: usize,
    /// Piso mínimo de entropia de Shannon (bits por caractere) para textos não triviais.
    pub min_shannon_entropy_bits: f64,
    /// Comprimento mínimo em caracteres a partir do qual o piso de entropia é aplicado.
    pub min_chars_for_entropy: usize,
    /// Piso mínimo de densidade informacional (razão de tokens únicos / total de tokens).
    pub min_lexical_density: f64,
    /// Quantidade mínima de tokens a partir da qual o piso de densidade lexical é aplicado.
    pub min_tokens_for_density: usize,
}

impl Default for TenantIngestionPolicy {
    fn default() -> Self {
        Self {
            max_chunks_per_window: 32,
            max_duplicate_chunks: 1,
            min_shannon_entropy_bits: 2.2,
            min_chars_for_entropy: 16,
            min_lexical_density: 0.35,
            min_tokens_for_density: 6,
        }
    }
}

/// Motivo determinístico de rejeição fail-closed do guarda anti-chaff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChaffRejectionReason {
    EmptyTenant,
    InvalidPolicy,
    DuplicateFlood,
    NearDuplicateFlood,
    LowEntropyChaff,
    LowLexicalDensity,
    WindowQuotaExceeded,
}

/// Erro fail-closed emitido ao bloquear lotes de spam/chaff ou inundação por tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChaffGuardError {
    pub tenant: String,
    pub reason: ChaffRejectionReason,
    pub detail: String,
}

impl fmt::Display for ChaffGuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "FAIL_CLOSED: anti-chaff RAG rejeitou tenant '{}' ({:?}): {}",
            self.tenant, self.reason, self.detail
        )
    }
}

impl std::error::Error for ChaffGuardError {}

/// Relatório determinístico de admissão anti-chaff e redação de PII para auditoria.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChaffGuardReport {
    pub tenant: String,
    pub admitted_chunks: usize,
    pub unique_content_hashes: usize,
    pub pii_redaction: PiiRedactionReceipt,
}

static RAG_CHAFF_REJECTIONS_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Retorna o valor acumulado do contador `arkhe_rag_chaff_rejections_total`.
pub fn rag_chaff_rejections_total() -> u64 {
    RAG_CHAFF_REJECTIONS_TOTAL.load(Ordering::Relaxed)
}

fn record_chaff_rejection(
    tenant: &str,
    reason: ChaffRejectionReason,
    detail: String,
) -> ChaffGuardError {
    RAG_CHAFF_REJECTIONS_TOTAL.fetch_add(1, Ordering::Relaxed);
    ChaffGuardError {
        tenant: tenant.to_string(),
        reason,
        detail,
    }
}

/// Calcula a entropia de Shannon (em bits por caractere) de um texto normalizado.
pub fn shannon_entropy_bits(text: &str) -> f64 {
    let mut counts: BTreeMap<char, usize> = BTreeMap::new();
    let mut total = 0usize;
    for ch in text.chars() {
        *counts.entry(ch).or_insert(0) += 1;
        total += 1;
    }
    if total == 0 {
        return 0.0;
    }
    let total_f = total as f64;
    counts.values().fold(0.0, |acc, &count| {
        let p = count as f64 / total_f;
        acc - p * p.log2()
    })
}

fn normalized_content_hash(text: &str) -> [u8; 32] {
    let normalized = text
        .split_whitespace()
        .map(str::to_lowercase)
        .collect::<Vec<_>>()
        .join(" ");
    arkhe_cognition_sdk::Digest32::blake3(b"AKG:RAG:CHAFF:CONTENT:v1\0", normalized.as_bytes()).0
}

fn near_duplicate_signature(tokens: &[String]) -> Option<[u8; 32]> {
    if tokens.len() < 4 {
        return None;
    }
    let unique_sorted: BTreeSet<&str> = tokens.iter().map(String::as_str).collect();
    let joined = unique_sorted.into_iter().collect::<Vec<_>>().join("\x1f");
    Some(arkhe_cognition_sdk::Digest32::blake3(b"AKG:RAG:CHAFF:NEAR:v1\0", joined.as_bytes()).0)
}

#[derive(Debug, Default)]
struct TenantChaffWindow {
    admitted_count: usize,
    content_hashes: BTreeMap<[u8; 32], usize>,
    near_dup_hashes: BTreeMap<[u8; 32], usize>,
}

/// Delta incremental `O(|batch|)` para staging atômico de admissão antes do commit
/// em [`TenantChaffWindow`], evitando clonar os mapas históricos `O(H)` a cada lote.
#[derive(Debug, Default)]
struct BatchAdmissionDelta {
    admitted_chunks: usize,
    content_hashes: BTreeMap<[u8; 32], usize>,
    near_dup_hashes: BTreeMap<[u8; 32], usize>,
}

impl BatchAdmissionDelta {
    fn stage_content_hash(
        &mut self,
        existing: Option<&TenantChaffWindow>,
        hash: [u8; 32],
    ) -> usize {
        let base = existing
            .and_then(|w| w.content_hashes.get(&hash))
            .copied()
            .unwrap_or(0);
        let delta = self.content_hashes.entry(hash).or_insert(0);
        *delta += 1;
        base.saturating_add(*delta)
    }

    fn stage_near_dup_hash(
        &mut self,
        existing: Option<&TenantChaffWindow>,
        hash: [u8; 32],
    ) -> usize {
        let base = existing
            .and_then(|w| w.near_dup_hashes.get(&hash))
            .copied()
            .unwrap_or(0);
        let delta = self.near_dup_hashes.entry(hash).or_insert(0);
        *delta += 1;
        base.saturating_add(*delta)
    }

    fn record_admitted(&mut self) {
        self.admitted_chunks += 1;
    }

    fn commit_into(self, window: &mut TenantChaffWindow) {
        window.admitted_count += self.admitted_chunks;
        for (hash, delta) in self.content_hashes {
            *window.content_hashes.entry(hash).or_insert(0) += delta;
        }
        for (hash, delta) in self.near_dup_hashes {
            *window.near_dup_hashes.entry(hash).or_insert(0) += delta;
        }
    }
}

/// Guarda determinística de ingestão/recuperação anti-chaff, anti-duplicação e redação de PII por tenant.
#[derive(Debug)]
pub struct TenantChaffGuard {
    policy: TenantIngestionPolicy,
    pii_policy: PiiRedactionPolicy,
    tenants: BTreeMap<String, TenantChaffWindow>,
}

impl TenantChaffGuard {
    pub fn new(policy: TenantIngestionPolicy) -> Result<Self, ChaffGuardError> {
        if policy.max_chunks_per_window == 0
            || policy.max_duplicate_chunks == 0
            || !policy.min_shannon_entropy_bits.is_finite()
            || policy.min_shannon_entropy_bits < 0.0
            || !policy.min_lexical_density.is_finite()
            || !(0.0..=1.0).contains(&policy.min_lexical_density)
        {
            return Err(record_chaff_rejection(
                "",
                ChaffRejectionReason::InvalidPolicy,
                "política de ingestão anti-chaff inválida".into(),
            ));
        }
        Ok(Self {
            policy,
            pii_policy: PiiRedactionPolicy::default(),
            tenants: BTreeMap::new(),
        })
    }

    /// Configura explicitamente a política de redação de PII brasileira aplicada na admissão.
    pub fn with_pii_policy(mut self, pii_policy: PiiRedactionPolicy) -> Self {
        self.pii_policy = pii_policy;
        self
    }

    pub fn policy(&self) -> &TenantIngestionPolicy {
        &self.policy
    }

    pub fn pii_policy(&self) -> &PiiRedactionPolicy {
        &self.pii_policy
    }

    /// Valida e admite um lote de chunks textuais para `tenant` em modo fail-closed (atômico).
    pub fn admit_texts<'a, I>(
        &mut self,
        tenant: &str,
        texts: I,
    ) -> Result<ChaffGuardReport, ChaffGuardError>
    where
        I: IntoIterator<Item = &'a str>,
    {
        let trimmed_tenant = tenant.trim();
        if trimmed_tenant.is_empty() {
            return Err(record_chaff_rejection(
                tenant,
                ChaffRejectionReason::EmptyTenant,
                "tenant obrigatório para admissão RAG".into(),
            ));
        }

        let batch: Vec<&'a str> = texts.into_iter().collect();
        let existing = self.tenants.get(trimmed_tenant);
        let existing_admitted = existing.map_or(0, |w| w.admitted_count);

        if existing_admitted.saturating_add(batch.len()) > self.policy.max_chunks_per_window {
            return Err(record_chaff_rejection(
                trimmed_tenant,
                ChaffRejectionReason::WindowQuotaExceeded,
                format!(
                    "cota de ingestão da janela ({}) excedida (atual={}, lote={})",
                    self.policy.max_chunks_per_window,
                    existing_admitted,
                    batch.len()
                ),
            ));
        }

        let mut delta = BatchAdmissionDelta::default();

        for text in &batch {
            let trimmed = text.trim();
            if trimmed.chars().count() >= self.policy.min_chars_for_entropy {
                let entropy = shannon_entropy_bits(trimmed);
                if entropy < self.policy.min_shannon_entropy_bits {
                    return Err(record_chaff_rejection(
                        trimmed_tenant,
                        ChaffRejectionReason::LowEntropyChaff,
                        format!(
                            "entropia de Shannon ({entropy:.3} bits) abaixo do piso ({:.3} bits)",
                            self.policy.min_shannon_entropy_bits
                        ),
                    ));
                }
            }

            let tokens = tokenize(trimmed);
            if tokens.len() >= self.policy.min_tokens_for_density {
                let unique_tokens: BTreeSet<&str> = tokens.iter().map(String::as_str).collect();
                let density = unique_tokens.len() as f64 / tokens.len() as f64;
                if density < self.policy.min_lexical_density {
                    return Err(record_chaff_rejection(
                        trimmed_tenant,
                        ChaffRejectionReason::LowLexicalDensity,
                        format!(
                            "densidade informacional ({density:.3}) abaixo do piso ({:.3})",
                            self.policy.min_lexical_density
                        ),
                    ));
                }
            }

            let content_hash = normalized_content_hash(trimmed);
            let dup_count = delta.stage_content_hash(existing, content_hash);
            if dup_count > self.policy.max_duplicate_chunks {
                return Err(record_chaff_rejection(
                    trimmed_tenant,
                    ChaffRejectionReason::DuplicateFlood,
                    format!(
                        "limite de chunks duplicados ({}) excedido",
                        self.policy.max_duplicate_chunks
                    ),
                ));
            }

            if let Some(near_hash) = near_duplicate_signature(&tokens) {
                let near_count = delta.stage_near_dup_hash(existing, near_hash);
                if near_count > self.policy.max_duplicate_chunks {
                    return Err(record_chaff_rejection(
                        trimmed_tenant,
                        ChaffRejectionReason::NearDuplicateFlood,
                        format!(
                            "limite de chunks quase-duplicados ({}) excedido",
                            self.policy.max_duplicate_chunks
                        ),
                    ));
                }
            }

            delta.record_admitted();
        }

        let window = self.tenants.entry(trimmed_tenant.to_string()).or_default();
        delta.commit_into(window);

        Ok(ChaffGuardReport {
            tenant: trimmed_tenant.to_string(),
            admitted_chunks: batch.len(),
            unique_content_hashes: window.content_hashes.len(),
            pii_redaction: PiiRedactionReceipt::default(),
        })
    }

    /// Valida, redige PII brasileira de forma determinística e admite um lote de [`Document`]
    /// para indexação por tenant em modo atômico (fail-closed).
    pub fn admit_documents(
        &mut self,
        tenant: &str,
        documents: &mut [Document],
    ) -> Result<ChaffGuardReport, ChaffGuardError> {
        let mut staged_texts = Vec::with_capacity(documents.len());
        let mut total_receipt = PiiRedactionReceipt::default();
        for doc in documents.iter() {
            let (sanitized, receipt) = self.pii_policy.redact_text(&doc.text);
            total_receipt.merge(&receipt);
            staged_texts.push(sanitized);
        }
        let mut report = self.admit_texts(tenant, staged_texts.iter().map(String::as_str))?;
        for (doc, sanitized) in documents.iter_mut().zip(staged_texts) {
            doc.text = sanitized;
        }
        report.pii_redaction = total_receipt;
        Ok(report)
    }
}

/// Erros fail-closed do contrato de reranking e verificação de artefatos pinados por SHA-256.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RerankerError {
    /// Falha de leitura do artefato de modelo local.
    Io(String),
    /// Digest SHA-256 esperado fora do formato hexadecimal de 64 caracteres.
    InvalidSha256Format(String),
    /// Digest SHA-256 calculado diverge do digest pinado.
    Sha256Mismatch { expected: String, actual: String },
    /// Feature `cross-encoder-onnx` ativa sem artefato ONNX pinado fornecido.
    MissingPinnedModel,
    /// Documento presente nos `hits` não pertence ao snapshot imutável (`Bm25Index`).
    UnknownDocument(String),
    /// Falha na inicialização ou inferência do runtime ONNX (`ort`).
    Inference(String),
    /// Score retornado pelo reranker não é finito (`NaN` ou infinito).
    NonFiniteScore { doc_id: String },
}

impl fmt::Display for RerankerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "falha ao ler artefato ONNX do reranker: {msg}"),
            Self::InvalidSha256Format(val) => {
                write!(
                    f,
                    "digest SHA-256 inválido para modelo de reranker (esperados 64 hex): {val}"
                )
            }
            Self::Sha256Mismatch { expected, actual } => write!(
                f,
                "divergência de SHA-256 no modelo ONNX do reranker: esperado {expected}, obtido {actual}"
            ),
            Self::MissingPinnedModel => write!(
                f,
                "feature cross-encoder-onnx exige artefato ONNX externo pinado por SHA-256"
            ),
            Self::UnknownDocument(id) => {
                write!(f, "reranker recebeu documento desconhecido: {id}")
            }
            Self::Inference(msg) => write!(f, "falha de inferência ONNX no reranker: {msg}"),
            Self::NonFiniteScore { doc_id } => {
                write!(
                    f,
                    "reranker produziu score não finito para o documento {doc_id}"
                )
            }
        }
    }
}

impl std::error::Error for RerankerError {}

impl From<RerankerError> for String {
    fn from(err: RerankerError) -> Self {
        err.to_string()
    }
}

/// Valida e normaliza um digest SHA-256 hexadecimal de 64 caracteres (minúsculo).
pub fn normalize_sha256_hex(expected_sha256: &str) -> Result<String, RerankerError> {
    let normalized = expected_sha256.trim().to_ascii_lowercase();
    if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RerankerError::InvalidSha256Format(
            expected_sha256.to_string(),
        ));
    }
    Ok(normalized)
}

/// Especificação de artefato ONNX local pinado por digest SHA-256.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedRerankerModel {
    model_path: PathBuf,
    expected_sha256: String,
    max_seq_len: usize,
}

impl PinnedRerankerModel {
    /// Cria uma especificação validada de modelo ONNX pinado por SHA-256.
    pub fn new(
        model_path: impl Into<PathBuf>,
        expected_sha256: impl AsRef<str>,
    ) -> Result<Self, RerankerError> {
        let normalized = normalize_sha256_hex(expected_sha256.as_ref())?;
        Ok(Self {
            model_path: model_path.into(),
            expected_sha256: normalized,
            max_seq_len: DEFAULT_RERANKER_MAX_SEQ_LEN,
        })
    }

    /// Define o comprimento máximo de sequência para modelos cross-encoder baseados em tokens.
    pub fn with_max_seq_len(mut self, max_seq_len: usize) -> Result<Self, RerankerError> {
        if max_seq_len == 0 {
            return Err(RerankerError::Inference(
                "max_seq_len deve ser maior que zero".into(),
            ));
        }
        self.max_seq_len = max_seq_len;
        Ok(self)
    }

    pub fn model_path(&self) -> &Path {
        &self.model_path
    }

    pub fn expected_sha256(&self) -> &str {
        &self.expected_sha256
    }

    pub fn max_seq_len(&self) -> usize {
        self.max_seq_len
    }

    /// Verifica em modo fail-closed o digest SHA-256 de `bytes` contra `expected_sha256`.
    pub fn verify_bytes(&self, bytes: &[u8]) -> Result<String, RerankerError> {
        let actual = crate::citation::sha256_hex(bytes);
        if actual != self.expected_sha256 {
            return Err(RerankerError::Sha256Mismatch {
                expected: self.expected_sha256.clone(),
                actual,
            });
        }
        Ok(actual)
    }

    /// Lê o artefato local do disco e valida seu digest SHA-256 antes de qualquer uso.
    pub fn read_and_verify(&self) -> Result<(Vec<u8>, String), RerankerError> {
        let bytes =
            std::fs::read(&self.model_path).map_err(|err| RerankerError::Io(err.to_string()))?;
        let digest = self.verify_bytes(&bytes)?;
        Ok((bytes, digest))
    }
}

/// Documento indexável no snapshot lexical com metadados explícitos de retenção LGPD.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    pub id: String,
    pub text: String,
    pub retention: ChunkRetentionMetadata,
}

impl Document {
    /// Constrói um documento com política de ciclo de vida padrão (sem expiração explícita).
    pub fn new(id: impl Into<String>, text: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            text: text.into(),
            retention: ChunkRetentionMetadata::default(),
        }
    }

    /// Constrói um documento com metadados explícitos de retenção e base legal LGPD.
    pub fn with_retention(
        id: impl Into<String>,
        text: impl Into<String>,
        retention: ChunkRetentionMetadata,
    ) -> Self {
        Self {
            id: id.into(),
            text: text.into(),
            retention,
        }
    }
}

/// Equal-weight RRF, one contribution per ID per ranker, one-based ranks.
/// A failed ranker is omitted. If both fail, return an error, not an empty success.
pub fn reciprocal_rank_fusion(
    lexical: Result<Vec<String>, String>,
    dense: Result<Vec<String>, String>,
    rank_constant: u32,
    k: usize,
) -> Result<Vec<Hit>, String> {
    if lexical.is_err() && dense.is_err() {
        return Err("both retrieval rankers failed".into());
    }
    let mut scores = BTreeMap::<String, f64>::new();
    let mut first_rank = BTreeMap::<String, usize>::new();
    for ranking in [lexical, dense].into_iter().flatten() {
        let mut seen = BTreeSet::new();
        for id in ranking {
            if seen.insert(id.clone()) {
                let rank = seen.len();
                *scores.entry(id.clone()).or_default() +=
                    1.0 / (f64::from(rank_constant) + rank as f64);
                first_rank
                    .entry(id)
                    .and_modify(|r| *r = (*r).min(rank))
                    .or_insert(rank);
            }
        }
    }
    let mut hits: Vec<_> = scores
        .into_iter()
        .map(|(id, score)| Hit { id, score })
        .collect();
    hits.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| first_rank[&a.id].cmp(&first_rank[&b.id]))
            .then_with(|| a.id.cmp(&b.id))
    });
    hits.truncate(k);
    Ok(hits)
}

pub struct HybridRetriever {
    pub lexical: Bm25Index,
    rank_constant: u32,
    candidate_limit: usize,
}

pub trait Reranker: Send + Sync {
    fn rerank(&self, query: &str, hits: Vec<Hit>, index: &Bm25Index) -> Result<Vec<Hit>, String>;
}

/// Contrato assíncrono de reranking com rastreabilidade opcional de digest SHA-256 do modelo pinado.
#[async_trait]
pub trait AsyncReranker: Send + Sync {
    /// Retorna o digest SHA-256 hexadecimal do artefato ONNX pinado, quando aplicável.
    fn model_sha256(&self) -> Option<&str> {
        None
    }

    /// Reordena `hits` para `query` de forma assíncrona contra o snapshot imutável `index`.
    async fn rerank_async(
        &self,
        query: &str,
        hits: Vec<Hit>,
        index: &Bm25Index,
    ) -> Result<Vec<Hit>, String>;
}

/// Query-token coverage heuristic, not a cross-encoder or semantic verifier.
/// Stable ties preserve fused order; scores remain RRF scores.
pub struct OverlapReranker;
impl Reranker for OverlapReranker {
    fn rerank(&self, query: &str, hits: Vec<Hit>, index: &Bm25Index) -> Result<Vec<Hit>, String> {
        let terms: BTreeSet<_> = tokenize(query).into_iter().collect();
        let mut scored = Vec::with_capacity(hits.len());
        for hit in hits {
            let document = index
                .document(&hit.id)
                .ok_or("reranker received unknown document")?;
            let tokens: BTreeSet<_> = tokenize(&document.text).into_iter().collect();
            let overlap = terms.intersection(&tokens).count();
            scored.push((hit, overlap));
        }
        scored.sort_by_key(|entry| std::cmp::Reverse(entry.1));
        Ok(scored.into_iter().map(|(hit, _)| hit).collect())
    }
}

/// Reranker determinístico calibrado em `[0.0, 1.0]` que combina:
/// - cobertura ponderada por IDF de Robertson (penalizando termos genéricos),
/// - alinhamento de bigramas ordenados da consulta (resistente a keyword stuffing),
/// - densidade lexical cosseno binária (penalizando distratores longos e ruidosos),
/// - prior RRF normalizado para desempate estável entre candidatos.
#[derive(Debug, Clone, PartialEq)]
pub struct CalibratedScoreReranker {
    idf_weight: f64,
    bigram_weight: f64,
    density_weight: f64,
    rrf_weight: f64,
}

impl Default for CalibratedScoreReranker {
    fn default() -> Self {
        Self {
            idf_weight: 0.45,
            bigram_weight: 0.25,
            density_weight: 0.15,
            rrf_weight: 0.15,
        }
    }
}

impl CalibratedScoreReranker {
    pub fn new(
        idf_weight: f64,
        bigram_weight: f64,
        density_weight: f64,
        rrf_weight: f64,
    ) -> Result<Self, String> {
        let weights = [idf_weight, bigram_weight, density_weight, rrf_weight];
        if weights.iter().any(|w| !w.is_finite() || *w < 0.0) {
            return Err("pesos do CalibratedScoreReranker devem ser finitos e >= 0.0".into());
        }
        let sum: f64 = weights.iter().sum();
        if !sum.is_finite() || sum <= 0.0 {
            return Err("soma dos pesos do CalibratedScoreReranker deve ser > 0.0".into());
        }
        Ok(Self {
            idf_weight: idf_weight / sum,
            bigram_weight: bigram_weight / sum,
            density_weight: density_weight / sum,
            rrf_weight: rrf_weight / sum,
        })
    }
}

impl Reranker for CalibratedScoreReranker {
    fn rerank(&self, query: &str, hits: Vec<Hit>, index: &Bm25Index) -> Result<Vec<Hit>, String> {
        if hits.is_empty() {
            return Ok(Vec::new());
        }
        for hit in &hits {
            if !hit.score.is_finite() {
                return Err("reranker received non-finite score".into());
            }
            if index.document(&hit.id).is_none() {
                return Err("reranker received unknown document".into());
            }
        }

        let query_tokens = tokenize(query);
        let query_unique: BTreeSet<&str> = query_tokens.iter().map(String::as_str).collect();
        let query_bigrams: BTreeSet<(&str, &str)> = query_tokens
            .windows(2)
            .map(|w| (w[0].as_str(), w[1].as_str()))
            .collect();

        let doc_count = index.doc_count() as f64;
        let term_idf = |term: &str| -> f64 {
            let df = index.term_df(term) as f64;
            (1.0 + (doc_count - df + 0.5).max(0.0) / (df + 0.5)).ln()
        };
        let total_query_idf: f64 = query_unique.iter().map(|t| term_idf(t)).sum();

        let max_rrf = hits.iter().map(|h| h.score).fold(0.0_f64, f64::max);

        let mut scored: Vec<(Hit, f64)> = Vec::with_capacity(hits.len());
        for hit in hits {
            let document = index
                .document(&hit.id)
                .ok_or("reranker received unknown document")?;
            let doc_tokens = tokenize(&document.text);
            let doc_unique: BTreeSet<&str> = doc_tokens.iter().map(String::as_str).collect();

            let idf_coverage = if total_query_idf > 0.0 {
                let matched_idf: f64 = query_unique
                    .iter()
                    .filter(|t| doc_unique.contains(*t))
                    .map(|t| term_idf(t))
                    .sum();
                (matched_idf / total_query_idf).clamp(0.0, 1.0)
            } else {
                0.0
            };

            let bigram_coverage = if !query_bigrams.is_empty() {
                let doc_bigrams: BTreeSet<(&str, &str)> = doc_tokens
                    .windows(2)
                    .map(|w| (w[0].as_str(), w[1].as_str()))
                    .collect();
                let matched = query_bigrams.intersection(&doc_bigrams).count();
                (matched as f64 / query_bigrams.len() as f64).clamp(0.0, 1.0)
            } else {
                idf_coverage
            };

            let lexical_density = if !query_unique.is_empty() && !doc_unique.is_empty() {
                let overlap = query_unique.intersection(&doc_unique).count() as f64;
                (overlap / ((query_unique.len() as f64) * (doc_unique.len() as f64)).sqrt())
                    .clamp(0.0, 1.0)
            } else {
                0.0
            };

            let rrf_norm = if max_rrf > 0.0 && hit.score > 0.0 {
                (hit.score / max_rrf).clamp(0.0, 1.0)
            } else {
                0.0
            };

            let calibrated = (self.idf_weight * idf_coverage
                + self.bigram_weight * bigram_coverage
                + self.density_weight * lexical_density
                + self.rrf_weight * rrf_norm)
                .clamp(0.0, 1.0);

            let original_rrf = hit.score;
            scored.push((
                Hit {
                    id: hit.id,
                    score: calibrated,
                },
                original_rrf,
            ));
        }

        scored.sort_by(|(a, a_rrf), (b, b_rrf)| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| b_rrf.total_cmp(a_rrf))
                .then_with(|| a.id.cmp(&b.id))
        });

        Ok(scored.into_iter().map(|(hit, _)| hit).collect())
    }
}

struct StrictJsonKeyChecker<'a> {
    duplicate_key: &'a mut Option<String>,
}

impl<'de> serde::de::DeserializeSeed<'de> for StrictJsonKeyChecker<'_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for StrictJsonKeyChecker<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("valor JSON válido sem chaves duplicadas")
    }

    fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u64<E>(self, _value: u64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i128<E>(self, _value: i128) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u128<E>(self, _value: u128) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_str<E>(self, _value: &str) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_string<E>(self, _value: String) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_bytes<E>(self, _value: &[u8]) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_byte_buf<E>(self, _value: Vec<u8>) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        while seq
            .next_element_seed(StrictJsonKeyChecker {
                duplicate_key: self.duplicate_key,
            })?
            .is_some()
        {}
        Ok(())
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        let mut seen = std::collections::HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            let normalized: String = key.nfc().collect();
            if !seen.insert(normalized) {
                *self.duplicate_key = Some(key);
                return Err(serde::de::Error::custom("chave JSON duplicada"));
            }
            map.next_value_seed(StrictJsonKeyChecker {
                duplicate_key: self.duplicate_key,
            })?;
        }
        Ok(())
    }
}

/// Desserializa um slice JSON de forma estrita em conformidade F0.1
/// (`UTF-8 -> NFC -> RFC 8785`), normalizando chaves de objetos em Unicode NFC
/// e rejeitando chaves duplicadas literais ou por colisão NFC (ex.: `"caf\u{00e9}"`
/// vs `"cafe\u{0301}"`) em qualquer nível de aninhamento antes da desserialização
/// tipada.
pub fn from_strict_json_slice<T: serde::de::DeserializeOwned>(slice: &[u8]) -> Result<T, String> {
    let mut duplicate_key: Option<String> = None;
    let mut deserializer = serde_json::Deserializer::from_slice(slice);

    let scan_result = serde::de::DeserializeSeed::deserialize(
        StrictJsonKeyChecker {
            duplicate_key: &mut duplicate_key,
        },
        &mut deserializer,
    );

    if let Some(key) = duplicate_key {
        return Err(format!("chave JSON duplicada: {key}"));
    }
    scan_result.map_err(|e| e.to_string())?;
    deserializer.end().map_err(|e| e.to_string())?;

    serde_json::from_slice(slice).map_err(|e| e.to_string())
}

/// Desserializa uma string JSON de forma estrita em conformidade F0.1
/// (`UTF-8 -> NFC -> RFC 8785`), normalizando chaves de objetos em Unicode NFC
/// e rejeitando chaves duplicadas literais ou por colisão NFC em qualquer nível
/// de aninhamento antes da desserialização tipada.
pub fn from_strict_json_str<T: serde::de::DeserializeOwned>(raw: &str) -> Result<T, String> {
    from_strict_json_slice(raw.as_bytes())
}

/// Documento enviado ao serviço HTTP de cross-encoder para reordenação.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrossEncoderDocument {
    pub id: String,
    pub text: String,
}

/// Requisição JSON para o adaptador [`CrossEncoderHttpReranker`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrossEncoderRequest {
    pub query: String,
    pub documents: Vec<CrossEncoderDocument>,
}

/// Pontuação individual retornada pelo serviço cross-encoder.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrossEncoderScoredDoc {
    pub id: String,
    pub score: f64,
}

/// Resposta JSON esperada do serviço cross-encoder.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrossEncoderResponse {
    pub results: Vec<CrossEncoderScoredDoc>,
}

/// Abstração de transporte HTTP para permitir injeção de clientes TLS (ex.: `reqwest`)
/// ou testes determinísticos sem dependência externa em `arkhe-rag`.
pub trait CrossEncoderTransport: Send + Sync {
    fn score(&self, request: &CrossEncoderRequest) -> Result<CrossEncoderResponse, String>;
}

/// Abstração assíncrona de transporte HTTP para clientes não bloqueantes (ex.: `reqwest`),
/// eliminando `spawn_blocking`, canais síncronos e runtimes secundários no caminho assíncrono.
#[async_trait]
pub trait AsyncCrossEncoderTransport: Send + Sync {
    async fn score_async(
        &self,
        request: &CrossEncoderRequest,
    ) -> Result<CrossEncoderResponse, String>;
}

/// Pool limitado de conexões TCP HTTP/1.1 keep-alive reutilizáveis para [`CrossEncoderHttpReranker`].
struct KeepAliveHttpPool {
    idle: Mutex<Vec<TcpStream>>,
    max_idle: usize,
}

impl KeepAliveHttpPool {
    const DEFAULT_MAX_IDLE: usize = 8;

    fn new(max_idle: usize) -> Self {
        Self {
            idle: Mutex::new(Vec::new()),
            max_idle: max_idle.max(1),
        }
    }

    fn take(&self) -> Option<TcpStream> {
        self.idle.lock().ok()?.pop()
    }

    fn put(&self, stream: TcpStream) {
        if let Ok(mut guard) = self.idle.lock() {
            if guard.len() < self.max_idle {
                guard.push(stream);
            }
        }
    }
}

/// Reranker HTTP opcional para serviços cross-encoder.
///
/// Por padrão opera em modo **fail-closed** (`fallback: None`): qualquer erro de rede,
/// timeout, HTTP != 2xx, JSON inválido, pontuação não-finita ou ID forjado/ausente
/// retorna `Err(...)`. Opcionalmente aceita um fallback determinístico (como
/// [`CalibratedScoreReranker`]) via [`Self::with_fallback`] ou
/// [`Self::with_calibrated_fallback`].
pub struct CrossEncoderHttpReranker {
    endpoint: String,
    timeout: Duration,
    bearer_token: Option<String>,
    transport: Option<Arc<dyn CrossEncoderTransport>>,
    async_transport: Option<Arc<dyn AsyncCrossEncoderTransport>>,
    fallback: Option<Arc<dyn Reranker>>,
    pool: Arc<KeepAliveHttpPool>,
}

impl CrossEncoderHttpReranker {
    pub fn new(endpoint: impl Into<String>, timeout: Duration) -> Result<Self, String> {
        let endpoint = endpoint.into().trim().to_string();
        let _ = parse_and_validate_endpoint(&endpoint, None)?;
        if timeout.is_zero() {
            return Err("timeout do CrossEncoderHttpReranker deve ser > 0".into());
        }
        Ok(Self {
            endpoint,
            timeout,
            bearer_token: None,
            transport: None,
            async_transport: None,
            fallback: None,
            pool: Arc::new(KeepAliveHttpPool::new(KeepAliveHttpPool::DEFAULT_MAX_IDLE)),
        })
    }

    pub fn with_bearer_token(mut self, token: impl Into<String>) -> Self {
        let token = token.into().trim().to_string();
        if !token.is_empty() {
            self.bearer_token = Some(token);
        }
        self
    }

    pub fn with_transport(mut self, transport: Arc<dyn CrossEncoderTransport>) -> Self {
        self.transport = Some(transport);
        self
    }

    /// Configura um transporte HTTP assíncrono nativo para [`AsyncReranker::rerank_async`],
    /// evitando `spawn_blocking` no hot-path assíncrono.
    pub fn with_async_transport(mut self, transport: Arc<dyn AsyncCrossEncoderTransport>) -> Self {
        self.async_transport = Some(transport);
        self
    }

    pub fn with_fallback(mut self, fallback: Arc<dyn Reranker>) -> Self {
        self.fallback = Some(fallback);
        self
    }

    pub fn with_calibrated_fallback(self) -> Self {
        self.with_fallback(Arc::new(CalibratedScoreReranker::default()))
    }

    fn post_http_json(
        &self,
        request: &CrossEncoderRequest,
    ) -> Result<CrossEncoderResponse, String> {
        post_http_json_with_pool(
            &self.endpoint,
            self.timeout,
            self.bearer_token.as_deref(),
            &self.pool,
            request,
        )
    }

    fn call_and_apply(
        &self,
        query: &str,
        hits: &[Hit],
        index: &Bm25Index,
    ) -> Result<Vec<Hit>, String> {
        let (req, rrf_by_id) = prepare_cross_encoder_request(query, hits, index)?;
        let resp = match &self.transport {
            Some(transport) => transport.score(&req)?,
            None => self.post_http_json(&req)?,
        };
        apply_cross_encoder_response(hits, &rrf_by_id, resp)
    }
}

enum HttpExchangeError {
    StaleConnection(String),
    Fatal(String),
}

impl HttpExchangeError {
    fn into_message(self) -> String {
        match self {
            Self::StaleConnection(msg) | Self::Fatal(msg) => msg,
        }
    }
}

fn is_stale_io_kind(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::BrokenPipe
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::UnexpectedEof
    )
}

struct ParsedCrossEncoderEndpoint {
    scheme: String,
    connect_host: String,
    port: u16,
    host_header: String,
    request_target: String,
}

fn contains_control_or_whitespace(raw: &str) -> bool {
    raw.bytes()
        .any(|b| b <= 0x1F || b == 0x7F || b.is_ascii_whitespace())
}

fn validate_bearer_token(token: &str) -> Result<(), String> {
    if token.is_empty() || contains_control_or_whitespace(token) {
        return Err(
            "bearer_token do CrossEncoderHttpReranker contém caracteres de controle ou espaços inválidos"
                .into(),
        );
    }
    Ok(())
}

fn parse_and_validate_endpoint(
    endpoint: &str,
    bearer_token: Option<&str>,
) -> Result<ParsedCrossEncoderEndpoint, String> {
    let policy = arkhe_core::egress::EgressUrlPolicy::HTTPS_OR_LOOPBACK_HTTP;
    if endpoint.is_empty() || contains_control_or_whitespace(endpoint) {
        return Err(
            "endpoint do CrossEncoderHttpReranker vazio ou com caracteres de controle/espaços"
                .into(),
        );
    }
    let parsed = url::Url::parse(endpoint)
        .map_err(|e| format!("endpoint do CrossEncoderHttpReranker inválido: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(
            "endpoint do CrossEncoderHttpReranker não pode conter credenciais (userinfo)".into(),
        );
    }
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(
            "endpoint do CrossEncoderHttpReranker deve iniciar com http:// ou https://".into(),
        );
    }
    if scheme == "http" && !policy.allow_loopback_http {
        return Err("endpoint http:// bloqueado por política de egresso".into());
    }

    let (connect_host, host_for_header, is_loopback) = match parsed.host() {
        Some(url::Host::Domain(domain)) => {
            let host_lower = domain.trim_end_matches('.').to_ascii_lowercase();
            if host_lower.is_empty() {
                return Err("host ausente no endpoint do CrossEncoderHttpReranker".into());
            }
            if arkhe_core::egress::is_metadata_hostname(&host_lower) {
                return Err(format!(
                    "host de metadata bloqueado por política anti-SSRF: {host_lower}"
                ));
            }
            let is_localhost = host_lower == "localhost" || host_lower.ends_with(".localhost");
            (domain.to_string(), domain.to_string(), is_localhost)
        }
        Some(url::Host::Ipv4(v4)) => {
            let ip = std::net::IpAddr::V4(v4);
            arkhe_core::egress::validate_outbound_ip(ip, true)?;
            let text = v4.to_string();
            (text.clone(), text, arkhe_core::egress::is_loopback_ip(ip))
        }
        Some(url::Host::Ipv6(v6)) => {
            let ip = std::net::IpAddr::V6(v6);
            arkhe_core::egress::validate_outbound_ip(ip, true)?;
            let text = v6.to_string();
            (
                text.clone(),
                format!("[{text}]"),
                arkhe_core::egress::is_loopback_ip(ip),
            )
        }
        None => return Err("host ausente no endpoint do CrossEncoderHttpReranker".into()),
    };

    if let Some(token) = bearer_token {
        validate_bearer_token(token)?;
        if scheme == "http" && !is_loopback {
            return Err(
                "Authorization: Bearer sobre http:// não-loopback é proibido; use https:// ou loopback"
                    .into(),
            );
        }
    }

    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| "porta ausente no endpoint do CrossEncoderHttpReranker".to_string())?;
    let host_header = match parsed.port() {
        Some(explicit_port) => format!("{host_for_header}:{explicit_port}"),
        None => host_for_header,
    };

    let mut request_target = parsed.path().to_string();
    if request_target.is_empty() {
        request_target.push('/');
    }
    if let Some(query) = parsed.query() {
        request_target.push('?');
        request_target.push_str(query);
    }
    if contains_control_or_whitespace(&request_target)
        || contains_control_or_whitespace(&host_header)
    {
        return Err(
            "alvo HTTP ou Host do CrossEncoderHttpReranker contém caracteres de controle/espaços"
                .into(),
        );
    }

    Ok(ParsedCrossEncoderEndpoint {
        scheme: scheme.to_string(),
        connect_host,
        port,
        host_header,
        request_target,
    })
}

fn open_http_stream(
    endpoint: &ParsedCrossEncoderEndpoint,
    require_loopback: bool,
    timeout: Duration,
) -> Result<TcpStream, String> {
    let resolved: Vec<std::net::SocketAddr> = (endpoint.connect_host.as_str(), endpoint.port)
        .to_socket_addrs()
        .map_err(|e| format!("falha ao resolver endpoint cross-encoder: {e}"))?
        .collect();
    let validated = arkhe_core::egress::SafeEgressResolver::new(true).validate_addrs(resolved)?;
    if require_loopback
        && validated
            .iter()
            .any(|addr| !arkhe_core::egress::is_loopback_ip(addr.ip()))
    {
        return Err(
            "resolução DNS retornou IP não-loopback para endpoint http:// com Bearer token".into(),
        );
    }
    let addr = validated[0];

    let stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("falha ao conectar ao cross-encoder: {e}"))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| format!("falha ao configurar read timeout: {e}"))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| format!("falha ao configurar write timeout: {e}"))?;
    Ok(stream)
}

fn read_chunked_body<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Vec<u8>, HttpExchangeError> {
    let mut body = Vec::new();
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = reader
            .read_until(b'\n', &mut line)
            .map_err(|e| HttpExchangeError::Fatal(format!("falha ao ler chunk HTTP: {e}")))?;
        if n == 0 {
            return Err(HttpExchangeError::Fatal(
                "resposta chunked truncada do cross-encoder".into(),
            ));
        }
        let line_str = std::str::from_utf8(&line)
            .map_err(|_| HttpExchangeError::Fatal("tamanho de chunk não UTF-8".into()))?
            .trim();
        let hex_len = line_str.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_len, 16)
            .map_err(|_| HttpExchangeError::Fatal("tamanho de chunk HTTP inválido".into()))?;
        if chunk_len == 0 {
            // Consome eventuais trailers até a linha em branco final.
            loop {
                line.clear();
                let t = reader.read_until(b'\n', &mut line).map_err(|e| {
                    HttpExchangeError::Fatal(format!("falha ao ler trailer HTTP: {e}"))
                })?;
                if t == 0 || line == b"\r\n" || line == b"\n" {
                    break;
                }
            }
            return Ok(body);
        }
        if body.len().saturating_add(chunk_len) > max_bytes {
            return Err(HttpExchangeError::Fatal(
                "resposta cross-encoder excedeu limite de 2 MiB".into(),
            ));
        }
        let start = body.len();
        body.resize(start + chunk_len, 0);
        reader.read_exact(&mut body[start..]).map_err(|e| {
            HttpExchangeError::Fatal(format!("falha ao ler corpo chunked cross-encoder: {e}"))
        })?;
        // Consome CRLF delimitador do chunk.
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).map_err(|e| {
            HttpExchangeError::Fatal(format!("delimitador de chunk HTTP inválido: {e}"))
        })?;
        if crlf != *b"\r\n" {
            return Err(HttpExchangeError::Fatal(
                "delimitador de chunk HTTP inválido".into(),
            ));
        }
    }
}

fn exchange_http_json(
    stream: &mut TcpStream,
    req_head: &[u8],
    req_body: &[u8],
    reused: bool,
) -> Result<(u16, Vec<u8>, bool), HttpExchangeError> {
    const MAX_HEADER_BYTES: usize = 64 * 1024;
    const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

    if let Err(err) = stream
        .write_all(req_head)
        .and_then(|()| stream.write_all(req_body))
    {
        let msg = format!("falha ao enviar requisição cross-encoder: {err}");
        return Err(if reused && is_stale_io_kind(err.kind()) {
            HttpExchangeError::StaleConnection(msg)
        } else {
            HttpExchangeError::Fatal(msg)
        });
    }

    let mut reader = BufReader::new(stream);
    let mut status_line = Vec::new();
    match reader.read_until(b'\n', &mut status_line) {
        Ok(0) => {
            let msg = "resposta HTTP vazia do cross-encoder".to_string();
            return Err(if reused {
                HttpExchangeError::StaleConnection(msg)
            } else {
                HttpExchangeError::Fatal(msg)
            });
        }
        Ok(_) => {}
        Err(err) => {
            let msg = format!("falha ao ler status HTTP do cross-encoder: {err}");
            return Err(if reused && is_stale_io_kind(err.kind()) {
                HttpExchangeError::StaleConnection(msg)
            } else {
                HttpExchangeError::Fatal(msg)
            });
        }
    }

    let mut header_bytes = status_line.len();
    let status_str = std::str::from_utf8(&status_line).map_err(|_| {
        HttpExchangeError::Fatal("cabeçalho HTTP não UTF-8 do cross-encoder".into())
    })?;
    let mut status_parts = status_str.split_whitespace();
    let http_version = status_parts
        .next()
        .ok_or_else(|| HttpExchangeError::Fatal("status HTTP inválido do cross-encoder".into()))?;
    let is_http_1_0 = http_version.eq_ignore_ascii_case("HTTP/1.0");
    let status_code = status_parts
        .next()
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| HttpExchangeError::Fatal("status HTTP inválido do cross-encoder".into()))?;

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut server_close = false;
    let mut server_keep_alive = false;
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = reader.read_until(b'\n', &mut line).map_err(|e| {
            HttpExchangeError::Fatal(format!(
                "falha ao ler cabeçalhos HTTP do cross-encoder: {e}"
            ))
        })?;
        if n == 0 {
            return Err(HttpExchangeError::Fatal(
                "resposta HTTP inválida do cross-encoder".into(),
            ));
        }
        header_bytes = header_bytes.saturating_add(n);
        if header_bytes > MAX_HEADER_BYTES {
            return Err(HttpExchangeError::Fatal(
                "cabeçalho HTTP do cross-encoder excedeu limite de 64 KiB".into(),
            ));
        }
        if line == b"\r\n" || line == b"\n" {
            break;
        }
        let header_line = std::str::from_utf8(&line).map_err(|_| {
            HttpExchangeError::Fatal("cabeçalho HTTP não UTF-8 do cross-encoder".into())
        })?;
        if let Some((name, value)) = header_line.split_once(':') {
            let name = name.trim();
            let value = value.trim();
            if name.eq_ignore_ascii_case("content-length") {
                let parsed = value.parse::<usize>().map_err(|_| {
                    HttpExchangeError::Fatal("Content-Length inválido do cross-encoder".into())
                })?;
                if let Some(prev) = content_length {
                    if prev != parsed {
                        return Err(HttpExchangeError::Fatal(
                            "Content-Length conflitante do cross-encoder".into(),
                        ));
                    }
                }
                content_length = Some(parsed);
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                if value
                    .split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("chunked"))
                {
                    is_chunked = true;
                }
            } else if name.eq_ignore_ascii_case("connection") {
                for tok in value.split(',') {
                    let tok = tok.trim();
                    if tok.eq_ignore_ascii_case("close") {
                        server_close = true;
                    } else if tok.eq_ignore_ascii_case("keep-alive") {
                        server_keep_alive = true;
                    }
                }
            }
        }
    }

    let mut keep_alive = if is_http_1_0 {
        server_keep_alive && !server_close
    } else {
        !server_close
    };

    let body = if is_chunked {
        read_chunked_body(&mut reader, MAX_RESPONSE_BYTES)?
    } else if let Some(len) = content_length {
        if len > MAX_RESPONSE_BYTES {
            return Err(HttpExchangeError::Fatal(
                "resposta cross-encoder excedeu limite de 2 MiB".into(),
            ));
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).map_err(|e| {
            HttpExchangeError::Fatal(format!("falha ao ler resposta cross-encoder: {e}"))
        })?;
        buf
    } else {
        keep_alive = false;
        let mut buf = Vec::new();
        (&mut reader)
            .take((MAX_RESPONSE_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| {
                HttpExchangeError::Fatal(format!("falha ao ler resposta cross-encoder: {e}"))
            })?;
        if buf.len() > MAX_RESPONSE_BYTES {
            return Err(HttpExchangeError::Fatal(
                "resposta cross-encoder excedeu limite de 2 MiB".into(),
            ));
        }
        buf
    };

    if !reader.buffer().is_empty() {
        keep_alive = false;
    }

    Ok((status_code, body, keep_alive))
}

fn post_http_json_with_pool(
    endpoint: &str,
    timeout: Duration,
    bearer_token: Option<&str>,
    pool: &KeepAliveHttpPool,
    request: &CrossEncoderRequest,
) -> Result<CrossEncoderResponse, String> {
    let parsed = parse_and_validate_endpoint(endpoint, bearer_token)?;
    if parsed.scheme != "http" {
        return Err("endpoint https:// exige transporte TLS explícito via with_transport".into());
    }
    let require_loopback = bearer_token.is_some();
    let body = serde_json::to_vec(request)
        .map_err(|e| format!("falha ao serializar requisição cross-encoder: {e}"))?;

    let mut req_head = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n",
        parsed.request_target,
        parsed.host_header,
        body.len()
    );
    if let Some(token) = bearer_token {
        req_head.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    req_head.push_str("\r\n");

    let (status_code, response_body) = if let Some(mut pooled_stream) = pool.take() {
        match exchange_http_json(&mut pooled_stream, req_head.as_bytes(), &body, true) {
            Ok((status, resp_body, keep_alive)) => {
                if keep_alive && (200..300).contains(&status) {
                    pool.put(pooled_stream);
                }
                (status, resp_body)
            }
            Err(HttpExchangeError::StaleConnection(_)) => {
                drop(pooled_stream);
                let mut fresh_stream = open_http_stream(&parsed, require_loopback, timeout)?;
                let (status, resp_body, keep_alive) =
                    exchange_http_json(&mut fresh_stream, req_head.as_bytes(), &body, false)
                        .map_err(HttpExchangeError::into_message)?;
                if keep_alive && (200..300).contains(&status) {
                    pool.put(fresh_stream);
                }
                (status, resp_body)
            }
            Err(HttpExchangeError::Fatal(msg)) => return Err(msg),
        }
    } else {
        let mut fresh_stream = open_http_stream(&parsed, require_loopback, timeout)?;
        let (status, resp_body, keep_alive) =
            exchange_http_json(&mut fresh_stream, req_head.as_bytes(), &body, false)
                .map_err(HttpExchangeError::into_message)?;
        if keep_alive && (200..300).contains(&status) {
            pool.put(fresh_stream);
        }
        (status, resp_body)
    };

    if !(200..300).contains(&status_code) {
        return Err(format!("cross-encoder retornou HTTP {status_code}"));
    }

    from_strict_json_slice(&response_body)
        .map_err(|e| format!("JSON inválido retornado pelo cross-encoder: {e}"))
}

fn prepare_cross_encoder_request(
    query: &str,
    hits: &[Hit],
    index: &Bm25Index,
) -> Result<(CrossEncoderRequest, BTreeMap<String, f64>), String> {
    let mut documents = Vec::with_capacity(hits.len());
    let mut rrf_by_id = BTreeMap::<String, f64>::new();
    for hit in hits {
        let doc = index
            .document(&hit.id)
            .ok_or("reranker received unknown document")?;
        documents.push(CrossEncoderDocument {
            id: doc.id.clone(),
            text: doc.text.clone(),
        });
        rrf_by_id.insert(hit.id.clone(), hit.score);
    }

    Ok((
        CrossEncoderRequest {
            query: query.to_string(),
            documents,
        },
        rrf_by_id,
    ))
}

fn apply_cross_encoder_response(
    hits: &[Hit],
    rrf_by_id: &BTreeMap<String, f64>,
    resp: CrossEncoderResponse,
) -> Result<Vec<Hit>, String> {
    let mut scores_by_id = BTreeMap::<String, f64>::new();
    for entry in resp.results {
        if !entry.score.is_finite() {
            return Err("cross-encoder retornou pontuação não finita".into());
        }
        if !rrf_by_id.contains_key(entry.id.as_str()) {
            return Err("cross-encoder retornou documento fora dos candidatos".into());
        }
        if scores_by_id.insert(entry.id, entry.score).is_some() {
            return Err("cross-encoder retornou ID duplicado".into());
        }
    }
    if scores_by_id.len() != rrf_by_id.len() {
        return Err("cross-encoder omitiu candidatos da resposta".into());
    }

    let mut ranked: Vec<(Hit, f64)> = hits
        .iter()
        .map(|hit| {
            let score = scores_by_id[&hit.id];
            (
                Hit {
                    id: hit.id.clone(),
                    score,
                },
                hit.score,
            )
        })
        .collect();
    ranked.sort_by(|(a, a_rrf), (b, b_rrf)| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| b_rrf.total_cmp(a_rrf))
            .then_with(|| a.id.cmp(&b.id))
    });
    Ok(ranked.into_iter().map(|(hit, _)| hit).collect())
}

impl Reranker for CrossEncoderHttpReranker {
    fn rerank(&self, query: &str, hits: Vec<Hit>, index: &Bm25Index) -> Result<Vec<Hit>, String> {
        for hit in &hits {
            if !hit.score.is_finite() {
                return Err("reranker received non-finite score".into());
            }
            if index.document(&hit.id).is_none() {
                return Err("reranker received unknown document".into());
            }
        }
        if hits.is_empty() {
            return Ok(Vec::new());
        }
        match self.call_and_apply(query, &hits, index) {
            Ok(ranked) => Ok(ranked),
            Err(err) => match &self.fallback {
                Some(fallback) => fallback.rerank(query, hits, index),
                None => Err(err),
            },
        }
    }
}

#[async_trait]
impl AsyncReranker for CrossEncoderHttpReranker {
    async fn rerank_async(
        &self,
        query: &str,
        hits: Vec<Hit>,
        index: &Bm25Index,
    ) -> Result<Vec<Hit>, String> {
        for hit in &hits {
            if !hit.score.is_finite() {
                return Err("reranker received non-finite score".into());
            }
            if index.document(&hit.id).is_none() {
                return Err("reranker received unknown document".into());
            }
        }
        if hits.is_empty() {
            return Ok(Vec::new());
        }

        let (req, rrf_by_id) = prepare_cross_encoder_request(query, &hits, index)?;

        let result = if let Some(async_transport) = &self.async_transport {
            async_transport
                .score_async(&req)
                .await
                .and_then(|resp| apply_cross_encoder_response(&hits, &rrf_by_id, resp))
        } else {
            let endpoint = self.endpoint.clone();
            let timeout = self.timeout;
            let bearer_token = self.bearer_token.clone();
            let transport = self.transport.clone();
            let pool = Arc::clone(&self.pool);

            tokio::task::spawn_blocking(move || match transport {
                Some(transport) => transport.score(&req),
                None => post_http_json_with_pool(
                    &endpoint,
                    timeout,
                    bearer_token.as_deref(),
                    &pool,
                    &req,
                ),
            })
            .await
            .map_err(|err| format!("falha ao executar cross-encoder HTTP em spawn_blocking: {err}"))
            .and_then(|resp| resp)
            .and_then(|resp| apply_cross_encoder_response(&hits, &rrf_by_id, resp))
        };

        match result {
            Ok(ranked) => Ok(ranked),
            Err(err) => match &self.fallback {
                Some(fallback) => fallback.rerank(query, hits, index),
                None => Err(err),
            },
        }
    }
}

#[async_trait]
impl AsyncReranker for OverlapReranker {
    async fn rerank_async(
        &self,
        query: &str,
        hits: Vec<Hit>,
        index: &Bm25Index,
    ) -> Result<Vec<Hit>, String> {
        self.rerank(query, hits, index)
    }
}

#[async_trait]
impl AsyncReranker for CalibratedScoreReranker {
    async fn rerank_async(
        &self,
        query: &str,
        hits: Vec<Hit>,
        index: &Bm25Index,
    ) -> Result<Vec<Hit>, String> {
        self.rerank(query, hits, index)
    }
}

/// Seleciona o reranker ativo conforme as feature flags compiladas.
///
/// Quando `cross-encoder-onnx` está desabilitada, retorna [`OverlapReranker`].
/// Quando `cross-encoder-onnx` está ativa, **substitui** [`OverlapReranker`] por
/// [`crate::onnx_reranker::OnnxCrossEncoderReranker`], exigindo um [`PinnedRerankerModel`]
/// válido e falhando fechado (`MissingPinnedModel`) caso ausente.
#[cfg(not(feature = "cross-encoder-onnx"))]
pub fn default_reranker(
    _pin: Option<&PinnedRerankerModel>,
) -> Result<Box<dyn AsyncReranker>, RerankerError> {
    Ok(Box::new(OverlapReranker))
}

/// Seleciona o reranker ativo conforme as feature flags compiladas.
///
/// Sob `--features cross-encoder-onnx`, substitui [`OverlapReranker`] por
/// [`crate::onnx_reranker::OnnxCrossEncoderReranker`] e exige artefato ONNX pinado por SHA-256.
#[cfg(feature = "cross-encoder-onnx")]
pub fn default_reranker(
    pin: Option<&PinnedRerankerModel>,
) -> Result<Box<dyn AsyncReranker>, RerankerError> {
    let pin = pin.ok_or(RerankerError::MissingPinnedModel)?;
    let reranker = crate::onnx_reranker::OnnxCrossEncoderReranker::from_pin(pin)?;
    Ok(Box::new(reranker))
}

impl HybridRetriever {
    pub fn new(
        lexical: Bm25Index,
        rank_constant: u32,
        candidate_limit: usize,
    ) -> Result<Self, String> {
        if !(1..=1024).contains(&candidate_limit) {
            return Err("candidate limit must be 1..=1024".into());
        }
        Ok(Self {
            lexical,
            rank_constant,
            candidate_limit,
        })
    }
    pub fn candidate_limit(&self) -> usize {
        self.candidate_limit
    }
    pub fn retrieve(
        &self,
        query: &str,
        dense: Result<Vec<String>, String>,
    ) -> Result<Vec<Hit>, String> {
        if let Ok(ids) = &dense {
            if ids.iter().any(|id| self.lexical.document(id).is_none()) {
                return Err("dense result is outside invariant snapshot".into());
            }
        }
        let lexical = self
            .lexical
            .search(query, self.candidate_limit)
            .into_iter()
            .map(|hit| hit.id)
            .collect();
        reciprocal_rank_fusion(Ok(lexical), dense, self.rank_constant, self.candidate_limit)
    }

    /// Recupera candidatos em modo fail-closed excluindo chunks expirados (`now_ms >= expires_at_ms`)
    /// ou marcados com tombstone por `doc_id`/`subject_id` (LGPD art. 18, VI) antes da fusão RRF
    /// e do reranking.
    pub fn retrieve_at(
        &self,
        query: &str,
        dense: Result<Vec<String>, String>,
        now_ms: u64,
        tombstones: &dyn LgpdTombstoneStore,
    ) -> Result<Vec<Hit>, String> {
        let is_eligible = |doc: &Document| -> bool {
            !doc.retention.is_expired_at(now_ms)
                && !tombstones.is_tombstoned(&doc.id, doc.retention.subject_id.as_deref())
        };
        let filtered_dense = match dense {
            Ok(ids) => {
                if ids.iter().any(|id| self.lexical.document(id).is_none()) {
                    return Err("dense result is outside invariant snapshot".into());
                }
                let kept = ids
                    .into_iter()
                    .filter(|id| self.lexical.document(id).is_some_and(is_eligible))
                    .collect();
                Ok(kept)
            }
            Err(err) => Err(err),
        };
        let lexical: Vec<String> = self
            .lexical
            .search(query, self.lexical.doc_count())
            .into_iter()
            .filter(|hit| self.lexical.document(&hit.id).is_some_and(is_eligible))
            .take(self.candidate_limit)
            .map(|hit| hit.id)
            .collect();
        reciprocal_rank_fusion(
            Ok(lexical),
            filtered_dense,
            self.rank_constant,
            self.candidate_limit,
        )
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    pub id: String,
    pub score: f64,
}

/// Estado epistêmico derivado exclusivamente de métricas reais de avaliação e calibração RAG
/// (invariantes AACA-I4, AACA-I9 e AACA-I11; nunca atribuído manualmente).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RagEpistemicState {
    Unverified,
    EmpiricallyValidated,
    CalibratedUnderShift,
}

/// Relatório determinístico de avaliação RAG sobre um conjunto congelado de consultas.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RagEvalReport {
    pub recall_at_k: f64,
    pub mrr: f64,
    pub ndcg: f64,
    pub faithfulness_rate: f64,
    pub ece: f64,
    pub conformal_coverage_under_shift: f64,
    pub derived_epistemic_state: RagEpistemicState,
}

fn write_jcs_string(s: &str, out: &mut Vec<u8>) {
    let normalized: String = s.nfc().collect();
    out.push(b'"');
    for ch in normalized.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{8}' => out.extend_from_slice(b"\\b"),
            '\u{9}' => out.extend_from_slice(b"\\t"),
            '\u{a}' => out.extend_from_slice(b"\\n"),
            '\u{c}' => out.extend_from_slice(b"\\f"),
            '\u{d}' => out.extend_from_slice(b"\\r"),
            c if (c as u32) < 0x20 => {
                out.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes());
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

fn write_jcs_number(n: &serde_json::Number, out: &mut Vec<u8>) -> Result<(), String> {
    if let Some(i) = n.as_i64() {
        out.extend_from_slice(i.to_string().as_bytes());
        return Ok(());
    }
    if let Some(u) = n.as_u64() {
        out.extend_from_slice(u.to_string().as_bytes());
        return Ok(());
    }
    let f = n
        .as_f64()
        .ok_or_else(|| format!("FAIL_CLOSED: número JSON inválido em JCS: {n}"))?;
    if !f.is_finite() {
        return Err(format!(
            "FAIL_CLOSED: número não finito (NaN/Inf) proibido em JCS: {f}"
        ));
    }
    if f == 0.0 {
        out.push(b'0');
        return Ok(());
    }
    if f.fract() == 0.0 && f.abs() < 1e21 {
        out.extend_from_slice(format!("{f:.0}").as_bytes());
        return Ok(());
    }
    let formatted = serde_json::to_string(&f)
        .map_err(|e| format!("FAIL_CLOSED: falha ao formatar float em JCS: {e}"))?;
    out.extend_from_slice(formatted.as_bytes());
    Ok(())
}

fn write_jcs_value(value: &serde_json::Value, out: &mut Vec<u8>) -> Result<(), String> {
    match value {
        serde_json::Value::Null => {
            out.extend_from_slice(b"null");
            Ok(())
        }
        serde_json::Value::Bool(true) => {
            out.extend_from_slice(b"true");
            Ok(())
        }
        serde_json::Value::Bool(false) => {
            out.extend_from_slice(b"false");
            Ok(())
        }
        serde_json::Value::Number(n) => write_jcs_number(n, out),
        serde_json::Value::String(s) => {
            write_jcs_string(s, out);
            Ok(())
        }
        serde_json::Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_jcs_value(item, out)?;
            }
            out.push(b']');
            Ok(())
        }
        serde_json::Value::Object(map) => {
            let mut normalized_entries: Vec<(String, &serde_json::Value)> =
                Vec::with_capacity(map.len());
            let mut seen_keys: BTreeSet<String> = BTreeSet::new();
            for (key, val) in map {
                let norm_key: String = key.nfc().collect();
                if !seen_keys.insert(norm_key.clone()) {
                    return Err(format!(
                        "FAIL_CLOSED: colisão de chaves após normalização NFC em JCS: {norm_key:?}"
                    ));
                }
                normalized_entries.push((norm_key, val));
            }
            normalized_entries.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            out.push(b'{');
            for (idx, (key, val)) in normalized_entries.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_jcs_string(key, out);
                out.push(b':');
                write_jcs_value(val, out)?;
            }
            out.push(b'}');
            Ok(())
        }
    }
}

/// Serializa um valor JSON em bytes UTF-8 canônicos sob disciplina `UTF-8 -> NFC -> JCS` (RFC 8785),
/// rejeitando floats não finitos (`NaN`/`Inf`) e colisões de chaves após normalização NFC.
pub fn canonical_jcs_bytes(value: &serde_json::Value) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    write_jcs_value(value, &mut out)?;
    Ok(out)
}

/// Calcula o digest SHA-256 hexadecimal (64 chars minúsculos) sobre `UTF-8 -> NFC -> JCS` (RFC 8785).
pub fn sha256_jcs_canonical(value: &serde_json::Value) -> Result<String, String> {
    let bytes = canonical_jcs_bytes(value)?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

impl RagEvalReport {
    /// Emite o digest SHA-256 canônico (`UTF-8 -> NFC -> JCS`, RFC 8785) do relatório de avaliação,
    /// falhando fechado se qualquer métrica numérica for não finita (`NaN`/`Inf`).
    pub fn canonical_jcs_digest(&self) -> Result<String, String> {
        let metrics = [
            ("recall_at_k", self.recall_at_k),
            ("mrr", self.mrr),
            ("ndcg", self.ndcg),
            ("faithfulness_rate", self.faithfulness_rate),
            ("ece", self.ece),
            (
                "conformal_coverage_under_shift",
                self.conformal_coverage_under_shift,
            ),
        ];
        for (name, val) in metrics {
            if !val.is_finite() {
                return Err(format!(
                    "FAIL_CLOSED: métrica '{name}' não finita ({val}) proibida em canonical_jcs_digest"
                ));
            }
        }
        let value = serde_json::to_value(self)
            .map_err(|e| format!("FAIL_CLOSED: erro ao serializar RagEvalReport: {e}"))?;
        sha256_jcs_canonical(&value)
    }

    /// Verifica de forma fail-closed se todas as métricas são finitas e atendem
    /// aos limiares mínimos exigidos.
    pub fn meets_thresholds(&self, min_recall: f64, min_mrr: f64, min_faithfulness: f64) -> bool {
        self.recall_at_k.is_finite()
            && self.mrr.is_finite()
            && self.ndcg.is_finite()
            && self.faithfulness_rate.is_finite()
            && min_recall.is_finite()
            && min_mrr.is_finite()
            && min_faithfulness.is_finite()
            && self.recall_at_k >= min_recall
            && self.mrr >= min_mrr
            && self.faithfulness_rate >= min_faithfulness
    }

    /// Verifica de forma fail-closed se as métricas empíricas e de calibração
    /// (`ece`, `conformal_coverage_under_shift` e `derived_epistemic_state`) atendem
    /// aos limiares exigidos sob AACA-I4, AACA-I9 e AACA-I11.
    pub fn meets_calibration_thresholds(
        &self,
        min_recall: f64,
        min_mrr: f64,
        min_faithfulness: f64,
        max_ece: f64,
        min_conformal_coverage: f64,
    ) -> bool {
        self.meets_thresholds(min_recall, min_mrr, min_faithfulness)
            && self.ece.is_finite()
            && (0.0..=1.0).contains(&self.ece)
            && self.conformal_coverage_under_shift.is_finite()
            && (0.0..=1.0).contains(&self.conformal_coverage_under_shift)
            && max_ece.is_finite()
            && (0.0..=1.0).contains(&max_ece)
            && min_conformal_coverage.is_finite()
            && (0.0..=1.0).contains(&min_conformal_coverage)
            && self.ece <= max_ece
            && self.conformal_coverage_under_shift >= min_conformal_coverage
            && self.derived_epistemic_state == RagEpistemicState::CalibratedUnderShift
    }
}

/// Deriva o estado epistêmico RAG exclusivamente das métricas reais avaliadas e limiares.
#[allow(clippy::too_many_arguments)]
pub fn derive_rag_epistemic_state(
    recall_at_k: f64,
    mrr: f64,
    ndcg: f64,
    faithfulness_rate: f64,
    ece: f64,
    conformal_coverage_under_shift: f64,
    min_recall: f64,
    min_mrr: f64,
    min_faithfulness: f64,
    max_ece: f64,
    min_conformal_coverage: f64,
) -> RagEpistemicState {
    let empirical_ok = recall_at_k.is_finite()
        && mrr.is_finite()
        && ndcg.is_finite()
        && faithfulness_rate.is_finite()
        && min_recall.is_finite()
        && min_mrr.is_finite()
        && min_faithfulness.is_finite()
        && recall_at_k >= min_recall
        && mrr >= min_mrr
        && faithfulness_rate >= min_faithfulness;
    if !empirical_ok {
        return RagEpistemicState::Unverified;
    }

    let calibration_ok = ece.is_finite()
        && (0.0..=1.0).contains(&ece)
        && conformal_coverage_under_shift.is_finite()
        && (0.0..=1.0).contains(&conformal_coverage_under_shift)
        && max_ece.is_finite()
        && (0.0..=1.0).contains(&max_ece)
        && min_conformal_coverage.is_finite()
        && (0.0..=1.0).contains(&min_conformal_coverage)
        && ece <= max_ece
        && conformal_coverage_under_shift >= min_conformal_coverage;

    if calibration_ok {
        RagEpistemicState::CalibratedUnderShift
    } else {
        RagEpistemicState::EmpiricallyValidated
    }
}

/// Calcula o Expected Calibration Error (ECE) determinístico em `num_bins` bins fixos
/// sobre pares `(score_calibrado, relevante)` em `[0.0, 1.0]`.
pub fn compute_ece(scored_labels: &[(f64, bool)], num_bins: usize) -> Result<f64, String> {
    if scored_labels.is_empty() {
        return Err("compute_ece requer ao menos uma observação".into());
    }
    if num_bins == 0 {
        return Err("compute_ece requer num_bins >= 1".into());
    }

    let mut bin_counts = vec![0usize; num_bins];
    let mut bin_conf_sums = vec![0.0_f64; num_bins];
    let mut bin_acc_sums = vec![0.0_f64; num_bins];

    for &(score, relevant) in scored_labels {
        if !score.is_finite() || !(0.0..=1.0).contains(&score) {
            return Err("compute_ece requer scores finitos no intervalo [0.0, 1.0]".into());
        }
        let bin_idx = ((score * num_bins as f64).floor() as usize).min(num_bins - 1);
        bin_counts[bin_idx] += 1;
        bin_conf_sums[bin_idx] += score;
        if relevant {
            bin_acc_sums[bin_idx] += 1.0;
        }
    }

    let total = scored_labels.len() as f64;
    let mut ece = 0.0_f64;
    for b in 0..num_bins {
        let count = bin_counts[b];
        if count == 0 {
            continue;
        }
        let count_f = count as f64;
        let avg_conf = bin_conf_sums[b] / count_f;
        let avg_acc = bin_acc_sums[b] / count_f;
        ece += (count_f / total) * (avg_conf - avg_acc).abs();
    }
    Ok(ece.clamp(0.0, 1.0))
}

/// Calcula a cobertura split conformal sob shift usando o quantil finito da partição de
/// calibração (`1.0 - score`) avaliado sobre `shifted_scores` ao nível `alpha` em `(0.0, 1.0)`.
pub fn compute_conformal_coverage_under_shift(
    calibration_scores: &[f64],
    shifted_scores: &[f64],
    alpha: f64,
) -> Result<f64, String> {
    if calibration_scores.is_empty() {
        return Err(
            "compute_conformal_coverage_under_shift requer partição de calibração não vazia".into(),
        );
    }
    if shifted_scores.is_empty() {
        return Err(
            "compute_conformal_coverage_under_shift requer consultas sob shift não vazias".into(),
        );
    }
    if !alpha.is_finite() || !(alpha > 0.0 && alpha < 1.0) {
        return Err(
            "compute_conformal_coverage_under_shift requer alpha finito em (0.0, 1.0)".into(),
        );
    }

    let mut cal_nonconformity = Vec::with_capacity(calibration_scores.len());
    for &score in calibration_scores {
        if !score.is_finite() || !(0.0..=1.0).contains(&score) {
            return Err(
                "compute_conformal_coverage_under_shift requer scores de calibração finitos em [0.0, 1.0]"
                    .into(),
            );
        }
        cal_nonconformity.push(1.0 - score);
    }
    for &score in shifted_scores {
        if !score.is_finite() || !(0.0..=1.0).contains(&score) {
            return Err(
                "compute_conformal_coverage_under_shift requer scores sob shift finitos em [0.0, 1.0]"
                    .into(),
            );
        }
    }

    cal_nonconformity.sort_by(f64::total_cmp);
    let n_cal = cal_nonconformity.len();
    let rank = (((n_cal as f64) + 1.0) * (1.0 - alpha)).ceil() as usize;
    if rank == 0 || rank > n_cal {
        return Err(
            "compute_conformal_coverage_under_shift: partição de calibração insuficiente para o nível alpha solicitado"
                .into(),
        );
    }
    let q_hat = cal_nonconformity[rank - 1];

    let covered = shifted_scores
        .iter()
        .filter(|&&score| (1.0 - score) <= q_hat)
        .count();
    Ok(covered as f64 / shifted_scores.len() as f64)
}

/// Calcula Recall@k para uma única consulta (fração de IDs relevantes presentes no top-k).
/// Retorna `0.0` quando `relevant_ids` está vazio ou `k == 0`.
pub fn compute_recall_at_k(retrieved_ids: &[String], relevant_ids: &[String], k: usize) -> f64 {
    if relevant_ids.is_empty() || k == 0 {
        return 0.0;
    }
    let relevant: BTreeSet<&str> = relevant_ids.iter().map(String::as_str).collect();
    let mut hits = 0usize;
    let mut seen = BTreeSet::new();
    for id in retrieved_ids.iter().take(k) {
        if seen.insert(id.as_str()) && relevant.contains(id.as_str()) {
            hits += 1;
        }
    }
    hits as f64 / relevant.len() as f64
}

/// Calcula o Reciprocal Rank (1 / posição_base_1 do primeiro ID relevante) até `k`.
/// Retorna `0.0` quando nenhum documento relevante aparece no top-k.
pub fn compute_reciprocal_rank(retrieved_ids: &[String], relevant_ids: &[String], k: usize) -> f64 {
    if relevant_ids.is_empty() || k == 0 {
        return 0.0;
    }
    let relevant: BTreeSet<&str> = relevant_ids.iter().map(String::as_str).collect();
    for (idx, id) in retrieved_ids.iter().take(k).enumerate() {
        if relevant.contains(id.as_str()) {
            return 1.0 / (idx + 1) as f64;
        }
    }
    0.0
}

/// Calcula NDCG@k binário (ganho 1 para documento relevante, 0 caso contrário).
/// Retorna `0.0` quando `relevant_ids` está vazio ou `k == 0`.
pub fn compute_ndcg_at_k(retrieved_ids: &[String], relevant_ids: &[String], k: usize) -> f64 {
    if relevant_ids.is_empty() || k == 0 {
        return 0.0;
    }
    let relevant: BTreeSet<&str> = relevant_ids.iter().map(String::as_str).collect();
    let mut dcg = 0.0;
    let mut seen = BTreeSet::new();
    for (idx, id) in retrieved_ids.iter().take(k).enumerate() {
        if seen.insert(id.as_str()) && relevant.contains(id.as_str()) {
            dcg += 1.0 / ((idx + 2) as f64).log2();
        }
    }
    let ideal_count = relevant.len().min(k);
    let idcg: f64 = (0..ideal_count)
        .map(|idx| 1.0 / ((idx + 2) as f64).log2())
        .sum();
    if idcg == 0.0 {
        0.0
    } else {
        dcg / idcg
    }
}

/// Unicode alphanumeric runs, lowercased; accents are preserved.
pub fn tokenize(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase)
        .collect()
}

pub struct Bm25Index {
    documents: BTreeMap<String, Document>,
    postings: BTreeMap<String, Vec<(String, usize)>>,
    lengths: BTreeMap<String, usize>,
    average_length: f64,
    k1: f64,
    b: f64,
}

impl Bm25Index {
    pub fn new(documents: Vec<Document>, k1: f64, b: f64) -> Result<Self, String> {
        if !k1.is_finite() || k1 <= 0.0 || !b.is_finite() || !(0.0..=1.0).contains(&b) {
            return Err("BM25 requires finite k1 > 0 and 0 <= b <= 1".into());
        }
        let mut index = Self {
            documents: BTreeMap::new(),
            postings: BTreeMap::new(),
            lengths: BTreeMap::new(),
            average_length: 0.0,
            k1,
            b,
        };
        for document in documents {
            if document.id.trim().is_empty()
                || document.id != document.id.trim()
                || index.documents.contains_key(&document.id)
            {
                return Err("empty, padded, or duplicate document ID".into());
            }
            let tokens = tokenize(&document.text);
            index.lengths.insert(document.id.clone(), tokens.len());
            let mut frequencies = BTreeMap::new();
            for token in tokens {
                *frequencies.entry(token).or_insert(0usize) += 1;
            }
            for (term, frequency) in frequencies {
                index
                    .postings
                    .entry(term)
                    .or_default()
                    .push((document.id.clone(), frequency));
            }
            index.documents.insert(document.id.clone(), document);
        }
        if !index.documents.is_empty() {
            index.average_length =
                index.lengths.values().sum::<usize>() as f64 / index.documents.len() as f64;
        }
        Ok(index)
    }

    /// Constrói um índice BM25 validando previamente o lote contra chaff/duplicação por tenant
    /// e aplicando redação determinística de PII brasileira antes da indexação.
    pub fn new_for_tenant(
        tenant: &str,
        mut documents: Vec<Document>,
        k1: f64,
        b: f64,
        policy: &TenantIngestionPolicy,
    ) -> Result<Self, String> {
        let mut guard = TenantChaffGuard::new(policy.clone()).map_err(|e| e.to_string())?;
        guard
            .admit_documents(tenant, &mut documents)
            .map_err(|e| e.to_string())?;
        Self::new(documents, k1, b)
    }

    pub fn document(&self, id: &str) -> Option<&Document> {
        self.documents.get(id)
    }
    pub fn documents(&self) -> impl Iterator<Item = &Document> {
        self.documents.values()
    }
    pub fn doc_count(&self) -> usize {
        self.documents.len()
    }
    pub fn term_df(&self, term: &str) -> usize {
        self.postings.get(term).map_or(0, Vec::len)
    }

    /// Positive Robertson IDF: ln(1 + (N - df + .5)/(df + .5)).
    /// Repeated query terms contribute once. Zero-match documents are omitted.
    pub fn search(&self, query: &str, k: usize) -> Vec<Hit> {
        if k == 0 || self.average_length == 0.0 {
            return Vec::new();
        }
        let mut scores = BTreeMap::<String, f64>::new();
        for term in tokenize(query).into_iter().collect::<BTreeSet<_>>() {
            if let Some(postings) = self.postings.get(&term) {
                let df = postings.len() as f64;
                let idf = (1.0 + (self.documents.len() as f64 - df + 0.5) / (df + 0.5)).ln();
                for (id, tf) in postings {
                    let tf = *tf as f64;
                    let norm =
                        1.0 - self.b + self.b * self.lengths[id] as f64 / self.average_length;
                    // Equivalent forms avoid overflow for very large k1 and
                    // reciprocal overflow for tiny positive k1.
                    let weight = if self.k1 >= 1.0 {
                        (1.0 + 1.0 / self.k1) / (1.0 / self.k1 + norm / tf)
                    } else {
                        tf * (self.k1 + 1.0) / (tf + self.k1 * norm)
                    };
                    *scores.entry(id.clone()).or_default() += idf * weight;
                }
            }
        }
        let mut hits: Vec<_> = scores
            .into_iter()
            .map(|(id, score)| Hit { id, score })
            .collect();
        hits.sort_by(|a, b| b.score.total_cmp(&a.score).then_with(|| a.id.cmp(&b.id)));
        hits.truncate(k);
        hits
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct PanicSyncTransport {
        calls: Arc<AtomicUsize>,
    }

    impl CrossEncoderTransport for PanicSyncTransport {
        fn score(&self, _request: &CrossEncoderRequest) -> Result<CrossEncoderResponse, String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            panic!("transporte síncrono não pode ser chamado quando async_transport está presente");
        }
    }

    struct StubAsyncTransport {
        calls: Arc<AtomicUsize>,
        fail: bool,
    }

    #[async_trait]
    impl AsyncCrossEncoderTransport for StubAsyncTransport {
        async fn score_async(
            &self,
            request: &CrossEncoderRequest,
        ) -> Result<CrossEncoderResponse, String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                return Err("falha simulada no transporte assíncrono".into());
            }
            let results = request
                .documents
                .iter()
                .map(|doc| CrossEncoderScoredDoc {
                    id: doc.id.clone(),
                    score: if doc.id == "pay" { 0.99 } else { 0.12 },
                })
                .collect();
            Ok(CrossEncoderResponse { results })
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn cross_encoder_http_reranker_awaits_async_transport_without_sync_fallback() {
        let index = Bm25Index::new(
            vec![
                Document::new("logs", "Logs de auditoria do sistema."),
                Document::new("pay", "Pagamentos exigem aprovação humana."),
            ],
            1.2,
            0.75,
        )
        .unwrap();
        let hits = vec![
            Hit {
                id: "logs".into(),
                score: 0.02,
            },
            Hit {
                id: "pay".into(),
                score: 0.01,
            },
        ];

        let sync_calls = Arc::new(AtomicUsize::new(0));
        let async_calls = Arc::new(AtomicUsize::new(0));
        let reranker = CrossEncoderHttpReranker::new(
            "https://reranker.example.com/score",
            Duration::from_secs(2),
        )
        .unwrap()
        .with_transport(Arc::new(PanicSyncTransport {
            calls: Arc::clone(&sync_calls),
        }))
        .with_async_transport(Arc::new(StubAsyncTransport {
            calls: Arc::clone(&async_calls),
            fail: false,
        }));

        let ranked = reranker
            .rerank_async("pagamentos aprovação", hits.clone(), &index)
            .await
            .unwrap();
        assert_eq!(ranked[0].id, "pay");
        assert_eq!(sync_calls.load(Ordering::SeqCst), 0);
        assert_eq!(async_calls.load(Ordering::SeqCst), 1);

        // Falha em modo fail-closed propaga erro; com fallback calibrado retorna reordenação determinística.
        let failing_fail_closed = CrossEncoderHttpReranker::new(
            "https://reranker.example.com/score",
            Duration::from_secs(2),
        )
        .unwrap()
        .with_async_transport(Arc::new(StubAsyncTransport {
            calls: Arc::new(AtomicUsize::new(0)),
            fail: true,
        }));
        assert!(failing_fail_closed
            .rerank_async("pagamentos aprovação", hits.clone(), &index)
            .await
            .is_err());

        let failing_with_fallback = failing_fail_closed.with_calibrated_fallback();
        let fallback_ranked = failing_with_fallback
            .rerank_async("pagamentos aprovação", hits.clone(), &index)
            .await
            .unwrap();
        let expected_calibrated = CalibratedScoreReranker::default()
            .rerank_async("pagamentos aprovação", hits, &index)
            .await
            .unwrap();
        assert_eq!(fallback_ranked, expected_calibrated);
    }

    #[test]
    fn test_cross_encoder_rejects_crlf_userinfo_and_non_loopback_private_ip() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::AtomicBool;
        use std::thread;

        let index = Bm25Index::new(
            vec![Document::new("doc1", "Documento de auditoria segura.")],
            1.2,
            0.75,
        )
        .unwrap();
        let hits = vec![Hit {
            id: "doc1".into(),
            score: 1.0,
        }];

        // 1. URLs com CRLF, espaços, userinfo (@) e IPs privados/link-local/metadata devem falhar fechado.
        for bad_url in [
            "http://127.0.0.1:8080/score\r\nX-Injected: 1",
            "http://127.0.0.1:8080/score HTTP/1.1",
            "http://127.0.0.1@169.254.169.254/latest/meta-data/",
            "http://user:pass@127.0.0.1:8080/score",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::ffff:169.254.169.254]/score",
            "http://10.0.0.1:8080/score",
            "http://[fe80::1]:8080/score",
            "http://metadata.google.internal/computeMetadata/v1/",
        ] {
            let result = CrossEncoderHttpReranker::new(bad_url, Duration::from_millis(200))
                .and_then(|r| r.rerank("auditoria", hits.clone(), &index));
            assert!(
                result.is_err(),
                "endpoint cross-encoder inseguro deve ser rejeitado fail-closed: {bad_url}"
            );
        }

        // 2. Bearer token com CRLF ou espaço deve ser rejeitado antes de enviar requisição ao socket.
        let crlf_hit = Arc::new(AtomicBool::new(false));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let crlf_hit_clone = Arc::clone(&crlf_hit);
        let server = thread::spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_millis(300);
            while std::time::Instant::now() < deadline {
                if let Ok((mut stream, _)) = listener.accept() {
                    crlf_hit_clone.store(true, Ordering::SeqCst);
                    let mut buf = [0u8; 2048];
                    let _ = stream.read(&mut buf);
                    let body = r#"{"results":[{"id":"doc1","score":0.9}]}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
        });

        for bad_token in [
            "tok\r\nX-Injected: evil",
            "tok\nX-Injected: evil",
            "tok with space",
        ] {
            let reranker = CrossEncoderHttpReranker::new(
                format!("http://{addr}/score"),
                Duration::from_millis(250),
            )
            .unwrap()
            .with_bearer_token(bad_token);
            let res = reranker.rerank("auditoria", hits.clone(), &index);
            assert!(
                res.is_err(),
                "bearer token com caracteres de controle/espaço deve ser rejeitado fail-closed: {bad_token:?}"
            );
        }
        server.join().unwrap();
        assert!(
            !crlf_hit.load(Ordering::SeqCst),
            "nenhuma conexão TCP deve ser enviada quando bearer_token contém CRLF ou espaço"
        );

        // 3. Authorization: Bearer sobre http:// não-loopback deve ser rejeitado fail-closed.
        let cleartext_res =
            CrossEncoderHttpReranker::new("http://93.184.216.34/score", Duration::from_millis(200))
                .and_then(|r| {
                    r.with_bearer_token("secret-prod-token").rerank(
                        "auditoria",
                        hits.clone(),
                        &index,
                    )
                });
        assert!(
            cleartext_res.is_err(),
            "Authorization: Bearer sobre http:// não-loopback deve ser rejeitado fail-closed"
        );
        let err_msg = cleartext_res.unwrap_err().to_ascii_lowercase();
        assert!(
            err_msg.contains("loopback") || err_msg.contains("https") || err_msg.contains("bearer"),
            "erro deve indicar rejeição de política de transporte/bearer (não erro genérico de rede), obteve: {err_msg}"
        );
    }
}
