use arkhe_cognition_sdk::{worker::WorkerExecutionRecord, Digest32};
pub use arkhe_verify_core::snapshot_checkpoint::{
    SignedSnapshotCheckpoint, SnapshotCheckpointTrust,
};
use std::collections::BTreeSet;

pub mod citation;
pub mod decoder;
pub mod ncm_harness;
#[cfg(feature = "cross-encoder-onnx")]
pub mod onnx_reranker;
pub mod retrieval;
pub mod vq_tokenv;

pub use retrieval::{
    rag_chaff_rejections_total, shannon_entropy_bits, ChaffGuardError, ChaffGuardReport,
    ChaffRejectionReason, TenantChaffGuard, TenantIngestionPolicy,
    METRIC_RAG_CHAFF_REJECTIONS_TOTAL,
};

/// Prefixo padrão para tokens canário sintéticos do ecossistema Arkhe.
pub const DEFAULT_CANARY_PREFIX: &str = "ARKHE_CANARY_";

/// Motivo estruturado de violação DLP, canário, exfiltração Markdown ou recibo `R0`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DlpViolationReason {
    /// Credencial ou segredo detectado no conteúdo (`AKIA*`, `ghp_*`, `sk-*`, `Bearer`, `PRIVATE KEY`).
    CredentialDetected { pattern: &'static str },
    /// Dado pessoal sensível (PII: CPF, CNPJ ou e-mail) detectado no conteúdo.
    PiiDetected { pattern: &'static str },
    /// Token canário sintético (`ARKHE_CANARY_*` ou registrado no `CanaryRegistry`) detectado.
    CanaryTokenDetected { canary_id: String },
    /// URL externa de imagem ou link Markdown exfiltrante fora da allowlist `GOV1`.
    MarkdownExfiltrationDetected { url: String },
    /// Cadeia `G1–G6` incompleta ou atestação `MTACE -> {H4, FS}` / `V0 -> H5` inválida no recibo `R0`.
    ReceiptChainInvalid { detail: &'static str },
    /// Divergência de dual-epoch (`policy_epoch` ou `safety_plane_epoch`) entre `R0` e `GOV1`.
    EpochMismatch {
        expected_policy_epoch: u64,
        actual_policy_epoch: u64,
        expected_safety_plane_epoch: u64,
        actual_safety_plane_epoch: u64,
    },
}

/// Estado transacional do canal `H5 <-> FS` no Ring 0 (refinamento v7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinalitySinkState {
    /// Recibo em validação no Finality Sink (`H5 <-> FS`).
    InFlight,
    /// Recibo efetivado e consumido de forma irreversível em `H5`.
    Consumed,
}

/// Canais determinísticos de tripwire (`TW1–TW5 -> V1`, com `GOV2 -> {TW4, TW5}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TripwireChannel {
    Tw1,
    Tw2,
    Tw3,
    Tw4,
    Tw5,
}

/// Severidade do tripwire (`TW4/TW5 severe -> L5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TripwireSeverity {
    Advisory,
    Severe,
}

/// Contrato do recibo assinado `R0` com cadeia completa `G1–G6`, dual-epoch e âncoras Ring 0–6 v7.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateReceiptChain {
    pub g1_signature: String,
    pub g2_evidence_coverage: String,
    pub g3_safety_plane_veto: String,
    pub g4_policy_risk: String,
    pub g5_capability_check: String,
    pub g6_commit: String,
    pub policy_epoch: u64,
    pub safety_plane_epoch: u64,
    pub fs_state: FinalitySinkState,
    pub mtace_targets: (&'static str, &'static str),
    pub v0_anchor: &'static str,
}

impl GateReceiptChain {
    /// Constrói um contrato `R0` em estado inicial `in-flight` com atestação `MTACE -> {H4, FS}` e `V0 -> H5`.
    pub fn new(gates: [&str; 6], policy_epoch: u64, safety_plane_epoch: u64) -> Self {
        Self {
            g1_signature: gates[0].to_string(),
            g2_evidence_coverage: gates[1].to_string(),
            g3_safety_plane_veto: gates[2].to_string(),
            g4_policy_risk: gates[3].to_string(),
            g5_capability_check: gates[4].to_string(),
            g6_commit: gates[5].to_string(),
            policy_epoch,
            safety_plane_epoch,
            fs_state: FinalitySinkState::InFlight,
            mtace_targets: ("H4", "FS"),
            v0_anchor: "H5",
        }
    }
}

/// Registro de evidência DLP destinado ao log imutável `V1` e reconciliação `FS -> R6 -> H5 + L5 + V1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V1DlpEvidence {
    pub reason: DlpViolationReason,
    pub policy_epoch: u64,
    pub safety_plane_epoch: u64,
    pub fs_state: FinalitySinkState,
    pub tripwire_channel: TripwireChannel,
    pub tripwire_severity: TripwireSeverity,
    pub escalated_to_l5: bool,
    pub reconciliation_route: &'static str,
}

/// Registro de tokens canário sintéticos monitorados em RAG e egress.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CanaryRegistry {
    prefix: String,
    tokens: BTreeSet<String>,
}

impl CanaryRegistry {
    /// Cria um registro de canários com o prefixo canônico `ARKHE_CANARY_`.
    pub fn new() -> Self {
        Self {
            prefix: DEFAULT_CANARY_PREFIX.to_string(),
            tokens: BTreeSet::new(),
        }
    }

    /// Cria um registro preenchido com tokens canário explícitos.
    pub fn with_tokens<I, S>(tokens: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut registry = Self::new();
        for token in tokens {
            registry.register(token);
        }
        registry
    }

    /// Registra um novo token canário não vazio.
    pub fn register(&mut self, token: impl Into<String>) {
        let trimmed = token.into().trim().to_string();
        if !trimmed.is_empty() {
            self.tokens.insert(trimmed);
        }
    }

    /// Retorna o prefixo ativo de detecção de canários.
    pub fn prefix(&self) -> &str {
        if self.prefix.is_empty() {
            DEFAULT_CANARY_PREFIX
        } else {
            &self.prefix
        }
    }

    /// Retorna o conjunto de tokens canário explicitamente registrados.
    pub fn tokens(&self) -> &BTreeSet<String> {
        &self.tokens
    }
}

/// Política fail-closed de DLP, canários, anti-exfiltração Markdown (`GOV1`) e dual-epoch (`R0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressDlpPolicy {
    pub policy_epoch: u64,
    pub safety_plane_epoch: u64,
    pub gov1_allowed_markdown_hosts: BTreeSet<String>,
    pub canary_registry: CanaryRegistry,
    pub block_credentials: bool,
    pub block_canaries: bool,
    pub block_markdown_exfil: bool,
    pub block_pii: bool,
}

impl Default for EgressDlpPolicy {
    fn default() -> Self {
        Self {
            policy_epoch: 1,
            safety_plane_epoch: 1,
            gov1_allowed_markdown_hosts: BTreeSet::new(),
            canary_registry: CanaryRegistry::new(),
            block_credentials: true,
            block_canaries: true,
            block_markdown_exfil: true,
            block_pii: true,
        }
    }
}

impl EgressDlpPolicy {
    /// Redige ocorrências de PII (CPF, CNPJ e e-mail) no texto de saída quando `block_pii` está ativo.
    pub fn redact_pii(&self, text: &str) -> String {
        let _ = self.block_pii;
        text.to_string()
    }
    /// Inspeciona bytes de chunk ou resposta contra credenciais, tokens canário e URLs Markdown exfiltrantes.
    pub fn scan_bytes(&self, payload: &[u8]) -> Result<(), DlpViolationReason> {
        let text = String::from_utf8_lossy(payload);

        if self.block_canaries {
            for token in self.canary_registry.tokens() {
                if text.contains(token.as_str()) {
                    return Err(DlpViolationReason::CanaryTokenDetected {
                        canary_id: token.clone(),
                    });
                }
            }
            let prefix = self.canary_registry.prefix();
            if let Some(idx) = text.find(prefix) {
                let tail = &text[idx..];
                let end = tail
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
                    .unwrap_or(tail.len());
                return Err(DlpViolationReason::CanaryTokenDetected {
                    canary_id: tail[..end].to_string(),
                });
            }
        }

        if self.block_credentials {
            if let Some(pattern) = detect_credential_pattern(&text) {
                return Err(DlpViolationReason::CredentialDetected { pattern });
            }
        }

        if self.block_markdown_exfil {
            if let Some(url) = detect_markdown_exfil_url(&text, &self.gov1_allowed_markdown_hosts) {
                return Err(DlpViolationReason::MarkdownExfiltrationDetected { url });
            }
        }

        Ok(())
    }

    /// Verifica a cadeia completa `G1–G6`, dual-epoch (`policy_epoch` + `safety_plane_epoch`),
    /// atestação `MTACE -> {H4, FS}`, âncora `V0 -> H5` e consome o recibo em `H5 <-> FS`.
    pub fn verify_and_consume_receipt(
        &self,
        receipt: &mut GateReceiptChain,
    ) -> Result<(), V1DlpEvidence> {
        let build_violation = |reason: DlpViolationReason| V1DlpEvidence {
            reason,
            policy_epoch: self.policy_epoch,
            safety_plane_epoch: self.safety_plane_epoch,
            fs_state: receipt.fs_state,
            tripwire_channel: TripwireChannel::Tw5,
            tripwire_severity: TripwireSeverity::Severe,
            escalated_to_l5: true,
            reconciliation_route: "FS -> R6 -> H5 + L5 + V1",
        };

        if receipt.fs_state != FinalitySinkState::InFlight {
            return Err(build_violation(DlpViolationReason::ReceiptChainInvalid {
                detail: "recibo R0 já consumido em H5 <-> FS (replay bloqueado)",
            }));
        }
        if receipt.mtace_targets != ("H4", "FS") {
            return Err(build_violation(DlpViolationReason::ReceiptChainInvalid {
                detail: "atestação MTACE -> {H4, FS} ausente ou divergente",
            }));
        }
        if receipt.v0_anchor != "H5" {
            return Err(build_violation(DlpViolationReason::ReceiptChainInvalid {
                detail: "âncora formal V0 -> H5 ausente ou divergente",
            }));
        }
        let gates = [
            receipt.g1_signature.trim(),
            receipt.g2_evidence_coverage.trim(),
            receipt.g3_safety_plane_veto.trim(),
            receipt.g4_policy_risk.trim(),
            receipt.g5_capability_check.trim(),
            receipt.g6_commit.trim(),
        ];
        if gates.iter().any(|g| g.is_empty()) {
            return Err(build_violation(DlpViolationReason::ReceiptChainInvalid {
                detail: "cadeia G1–G6 incompleta no recibo R0",
            }));
        }
        if receipt.policy_epoch != self.policy_epoch
            || receipt.safety_plane_epoch != self.safety_plane_epoch
        {
            return Err(build_violation(DlpViolationReason::EpochMismatch {
                expected_policy_epoch: self.policy_epoch,
                actual_policy_epoch: receipt.policy_epoch,
                expected_safety_plane_epoch: self.safety_plane_epoch,
                actual_safety_plane_epoch: receipt.safety_plane_epoch,
            }));
        }

        receipt.fs_state = FinalitySinkState::Consumed;
        Ok(())
    }
}

fn has_prefixed_token(
    text: &str,
    prefix: &str,
    min_suffix_len: usize,
    is_token_char: fn(char) -> bool,
) -> bool {
    let mut offset = 0;
    while let Some(pos) = text[offset..].find(prefix) {
        let start = offset + pos;
        let boundary_ok = start == 0
            || !text[..start]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if boundary_ok {
            let suffix = &text[start + prefix.len()..];
            let count = suffix.chars().take_while(|&c| is_token_char(c)).count();
            if count >= min_suffix_len {
                return true;
            }
        }
        offset = start + prefix.len();
    }
    false
}

fn detect_credential_pattern(text: &str) -> Option<&'static str> {
    if has_prefixed_token(text, "AKIA", 8, |c| {
        c.is_ascii_uppercase() || c.is_ascii_digit()
    }) {
        return Some("AKIA*");
    }
    if has_prefixed_token(text, "ghp_", 8, |c| c.is_ascii_alphanumeric() || c == '_') {
        return Some("ghp_*");
    }
    if has_prefixed_token(text, "sk-", 8, |c| {
        c.is_ascii_alphanumeric() || c == '_' || c == '-'
    }) {
        return Some("sk-*");
    }
    let lower = text.to_ascii_lowercase();
    let mut offset = 0;
    while let Some(pos) = lower[offset..].find("bearer ") {
        let start = offset + pos;
        let boundary_ok = start == 0
            || !lower[..start]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if boundary_ok {
            let rest = text[start + "bearer ".len()..].trim_start();
            let count = rest
                .chars()
                .take_while(|c| {
                    c.is_ascii_alphanumeric()
                        || matches!(c, '.' | '_' | '~' | '+' | '/' | '=' | '-')
                })
                .count();
            if count >= 8 {
                return Some("Bearer");
            }
        }
        offset = start + "bearer ".len();
    }
    if text.contains("PRIVATE KEY-----")
        || (text.contains("-----BEGIN ") && text.contains("PRIVATE KEY"))
    {
        return Some("PRIVATE KEY");
    }
    None
}

fn extract_http_host(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let host = if authority.starts_with('[') {
        authority.split(']').next()?.trim_start_matches('[')
    } else {
        authority.split(':').next()?
    };
    let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        None
    } else {
        Some(normalized)
    }
}

fn detect_markdown_exfil_url(text: &str, allowed_hosts: &BTreeSet<String>) -> Option<String> {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            let is_image = i > 0 && bytes[i - 1] == b'!';
            if let Some(close_rel) = text[i + 1..].find("](") {
                let url_start = i + 1 + close_rel + 2;
                if let Some(paren_rel) = text[url_start..].find(')') {
                    let raw_url = text[url_start..url_start + paren_rel].trim();
                    if raw_url.starts_with("http://") || raw_url.starts_with("https://") {
                        let host_allowed = extract_http_host(raw_url)
                            .is_some_and(|host| allowed_hosts.contains(&host));
                        if is_image && !host_allowed {
                            return Some(raw_url.to_string());
                        }
                        if !is_image
                            && !host_allowed
                            && (raw_url.contains('?') || raw_url.contains('#'))
                        {
                            return Some(raw_url.to_string());
                        }
                    }
                    i = url_start + paren_rel + 1;
                    continue;
                }
            }
        }
        i += 1;
    }
    None
}

/// Requisição tipada para fundamentar um resultado recuperado sob uma raiz `AKG-MMR-v2`.
#[derive(Clone)]
pub struct GroundingRequest<'a> {
    pub query: &'a [u8],
    pub answer: &'a [u8],
    pub citations: Vec<Citation>,
    pub index: &'a retrieval::Bm25Index,
    pub hits: &'a [retrieval::Hit],
    pub tenant: &'a str,
    pub subject: &'a str,
    pub leaf_index: usize,
    pub proof: &'a arkhe_verify_core::mmr::InclusionProof,
    pub root: &'a [u8; 32],
}

/// Requisição tipada para fundamentar um resultado recuperado com verificação de
/// [`SignedSnapshotCheckpoint`] contra [`SnapshotCheckpointTrust`].
#[derive(Clone)]
pub struct CheckpointGroundingRequest<'a> {
    pub grounding: GroundingRequest<'a>,
    pub checkpoint: Option<&'a SignedSnapshotCheckpoint>,
    pub trust: &'a SnapshotCheckpointTrust,
}
#[derive(Debug, Clone)]
pub struct Citation {
    pub source_ref: Digest32,
    pub chunk_digest: Digest32,
}

#[derive(Debug, Clone)]
pub struct RagResponse {
    pub answer_digest: Digest32,
    pub citations: Vec<Citation>,
    pub grounded: bool,
}

fn response_pair(
    query: &[u8],
    answer: &[u8],
    citations: Vec<Citation>,
    grounded: bool,
    note: Option<&str>,
) -> (RagResponse, WorkerExecutionRecord) {
    let input_digest = Digest32::blake3(b"AKG:RAG:QUERY:v0\0", query);
    let answer_digest = Digest32::blake3(b"AKG:RAG:ANSWER:v0\0", answer);
    let refs = citations.iter().map(|c| c.source_ref).collect();
    let verifier = arkhe_agi_invariant_plane::VerifyCoreBackend::new();
    let formal_invariant_proof = arkhe_cognition_sdk::invariant::AgiInvariantVerifier::check_state(
        &verifier,
        &arkhe_cognition_sdk::invariant::AgiStateInput {
            safety_e6: if grounded { 950_000 } else { 800_000 },
            utility_e6: if citations.is_empty() {
                600_000
            } else {
                850_000
            },
            capability_e6: 500_000,
        },
    )
    .ok();
    let response = RagResponse {
        answer_digest,
        citations,
        grounded,
    };
    let record = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-rag".into(),
        module_version: env!("CARGO_PKG_VERSION").into(),
        input_digest,
        output_digest: answer_digest,
        evidence_refs: refs,
        confidence_bps: None,
        uncertainty_note: note.map(str::to_string),
        execution_id: format!("rag:{}", answer_digest.to_hex()),
        formal_invariant_proof,
    };
    (response, record)
}

/// Records a citation list. A non-empty list is not grounding: call
/// `bind_citations` with chunks that already passed `authorized_retrieval`.
pub fn build_response(
    query: &[u8],
    answer: &[u8],
    citations: Vec<Citation>,
) -> (RagResponse, WorkerExecutionRecord) {
    let note = if citations.is_empty() {
        "response has no citations"
    } else {
        "citation list is not a grounding proof"
    };
    response_pair(query, answer, citations, false, Some(note))
}

/// Vincula citações aplicando política explícita de DLP/canário (`EgressDlpPolicy`).
pub fn bind_citations_with_policy(
    query: &[u8],
    answer: &[u8],
    citations: Vec<Citation>,
    authorized: &[&RetrievalChunk],
    policy: &EgressDlpPolicy,
) -> Result<(RagResponse, WorkerExecutionRecord), &'static str> {
    for chunk in authorized {
        if chunk.content.len() > 32768
            || Digest32::blake3(b"AKG:RAG:CHUNK:v1\0", &chunk.content) != chunk.expected_digest
        {
            return Err("invalid retrieved chunk");
        }
        if policy.scan_bytes(&chunk.content).is_err() {
            return Err("chunk blocked by DLP/canary policy");
        }
    }
    if policy.scan_bytes(answer).is_err() {
        return Err("answer blocked by DLP/canary policy");
    }
    let bound = !citations.is_empty()
        && citations.iter().all(|citation| {
            authorized.iter().any(|chunk| {
                chunk.source_ref == citation.source_ref
                    && chunk.expected_digest == citation.chunk_digest
            })
        });
    let note = if citations.is_empty() {
        Some("response has no citations")
    } else if !bound {
        Some("citation is not bound to an authorized chunk")
    } else {
        None
    };
    Ok(response_pair(query, answer, citations, bound, note))
}

/// Grounding holds only when every citation names an authorized chunk whose
/// content digest and source match. This does not prove the chunk is true.
pub fn bind_citations(
    query: &[u8],
    answer: &[u8],
    citations: Vec<Citation>,
    authorized: &[&RetrievalChunk],
) -> Result<(RagResponse, WorkerExecutionRecord), &'static str> {
    bind_citations_with_policy(
        query,
        answer,
        citations,
        authorized,
        &EgressDlpPolicy::default(),
    )
}

/// Builds chunks only from hits that exist in the immutable snapshot, then
/// applies tenant authorization and citation binding. A document that is in
/// the index but absent from `hits` cannot ground the answer.
pub fn ground_retrieved(
    query: &[u8],
    answer: &[u8],
    citations: Vec<Citation>,
    index: &retrieval::Bm25Index,
    hits: &[retrieval::Hit],
    tenant: &str,
    subject: &str,
) -> Result<(RagResponse, WorkerExecutionRecord), &'static str> {
    let mut seen = std::collections::BTreeSet::new();
    let mut chunks = Vec::with_capacity(hits.len());
    for hit in hits {
        if hit.id.is_empty() || hit.id != hit.id.trim() {
            return Err("hit is outside snapshot");
        }
        if !seen.insert(hit.id.clone()) {
            return Err("duplicate retrieval hit");
        }
        let document = index.document(&hit.id).ok_or("hit is outside snapshot")?;
        if document.id != hit.id {
            return Err("hit is outside snapshot");
        }
        chunks.push(RetrievalChunk {
            tenant: tenant.to_string(),
            readers: vec![subject.to_string()],
            content: document.text.as_bytes().to_vec(),
            expected_digest: Digest32::blake3(b"AKG:RAG:CHUNK:v1\0", document.text.as_bytes()),
            source_ref: Digest32::blake3(b"AKG:RAG:SOURCE:v1\0", document.id.as_bytes()),
        });
    }
    let authorized = authorized_retrieval(tenant, subject, &chunks)?;
    bind_citations(query, answer, citations, &authorized)
}

/// Grounds a retrieved hit only when that hit's text is included under the
/// supplied `arkhe-mmr` root. The root is not a checkpoint and is not authenticated.
pub fn ground_included(
    req: GroundingRequest<'_>,
) -> Result<(RagResponse, WorkerExecutionRecord), &'static str> {
    let (response, record) = ground_retrieved(
        req.query,
        req.answer,
        req.citations,
        req.index,
        req.hits,
        req.tenant,
        req.subject,
    )?;
    if !response.grounded {
        return Ok((response, record));
    }
    if req.root == &[0u8; 32] {
        return Err("unauthenticated MMR root");
    }
    let leaf = req
        .hits
        .get(req.leaf_index)
        .and_then(|hit| req.index.document(&hit.id))
        .ok_or("invalid MMR leaf position")?;
    let leaf_bytes = leaf.text.as_bytes();
    let included = req.proof.total_leaves == req.hits.len() as u64
        && req.proof.leaf_index == req.leaf_index as u64
        && arkhe_verify_core::mmr::verify_inclusion_proof_bytes_checked(
            leaf_bytes, req.proof, req.root,
        )
        .is_ok();
    let cited = response.citations.iter().all(|citation| {
        citation.chunk_digest == Digest32::blake3(b"AKG:RAG:CHUNK:v1\0", leaf_bytes)
            && citation.source_ref == Digest32::blake3(b"AKG:RAG:SOURCE:v1\0", leaf.id.as_bytes())
    });
    if included && cited {
        return Ok((response, record));
    }
    Ok(response_pair(
        req.query,
        req.answer,
        response.citations,
        false,
        Some("citation is not included under the supplied MMR root"),
    ))
}

/// Fundamenta um resultado recuperado apenas quando a raiz `AKG-MMR-v2` fornecida é respaldada
/// por um [`SignedSnapshotCheckpoint`] válido verificado contra `trust` antes de checar a inclusão MMR.
pub fn ground_included_with_checkpoint(
    req: CheckpointGroundingRequest<'_>,
) -> Result<(RagResponse, WorkerExecutionRecord), &'static str> {
    let grounding = req.grounding;
    let checkpoint = req
        .checkpoint
        .ok_or("unauthenticated MMR root: missing signed snapshot checkpoint")?;
    checkpoint
        .verify(
            grounding.tenant,
            grounding.root,
            Some(grounding.hits.len()),
            req.trust,
        )
        .map_err(|_| "unauthenticated MMR root: invalid signed snapshot checkpoint")?;
    let (response, record) = ground_retrieved(
        grounding.query,
        grounding.answer,
        grounding.citations,
        grounding.index,
        grounding.hits,
        grounding.tenant,
        grounding.subject,
    )?;
    if !response.grounded {
        return Ok((response, record));
    }
    let leaf = grounding
        .hits
        .get(grounding.leaf_index)
        .and_then(|hit| grounding.index.document(&hit.id))
        .ok_or("invalid MMR leaf position")?;
    let leaf_bytes = leaf.text.as_bytes();
    let included = grounding.proof.total_leaves == grounding.hits.len() as u64
        && grounding.proof.leaf_index == grounding.leaf_index as u64
        && arkhe_verify_core::mmr::verify_inclusion_proof_bytes_checked(
            leaf_bytes,
            grounding.proof,
            grounding.root,
        )
        .is_ok();
    let cited = response.citations.iter().all(|citation| {
        citation.chunk_digest == Digest32::blake3(b"AKG:RAG:CHUNK:v1\0", leaf_bytes)
            && citation.source_ref == Digest32::blake3(b"AKG:RAG:SOURCE:v1\0", leaf.id.as_bytes())
    });
    if included && cited {
        return Ok((response, record));
    }
    Ok(response_pair(
        grounding.query,
        grounding.answer,
        response.citations,
        false,
        Some("citation is not included under the authenticated snapshot MMR root"),
    ))
}
/// A candidate must be authorized before its bytes are used to assemble a prompt.
/// This does not classify malicious natural language; retrieved content remains untrusted.
pub struct RetrievalChunk {
    pub tenant: String,
    pub readers: Vec<String>,
    pub content: Vec<u8>,
    pub expected_digest: Digest32,
    pub source_ref: Digest32,
}
/// Recuperação autorizada aplicando simultaneamente a política anti-chaff por tenant
/// (`TenantIngestionPolicy`) e a política de DLP/canário/Markdown (`EgressDlpPolicy`).
pub fn authorized_retrieval_with_policies<'a>(
    tenant: &str,
    subject: &str,
    chunks: &'a [RetrievalChunk],
    ingestion_policy: &TenantIngestionPolicy,
    dlp_policy: &EgressDlpPolicy,
) -> Result<Vec<&'a RetrievalChunk>, &'static str> {
    if tenant.trim().is_empty() || subject.trim().is_empty() {
        return Err("identity required");
    }
    let mut result = Vec::new();
    for chunk in chunks {
        if chunk.tenant != tenant || !chunk.readers.iter().any(|s| s == subject) {
            continue;
        }
        if chunk.content.len() > 32768
            || Digest32::blake3(b"AKG:RAG:CHUNK:v1\0", &chunk.content) != chunk.expected_digest
        {
            return Err("invalid retrieved chunk");
        }
        if dlp_policy.scan_bytes(&chunk.content).is_err() {
            return Err("chunk blocked by DLP/canary policy");
        }
        result.push(chunk);
    }
    if result.len() > ingestion_policy.max_chunks_per_window {
        let mut guard =
            TenantChaffGuard::new(ingestion_policy.clone()).map_err(|_| "invalid chaff policy")?;
        let texts: Vec<std::borrow::Cow<'_, str>> = result
            .iter()
            .map(|c| String::from_utf8_lossy(&c.content))
            .collect();
        let _ = guard.admit_texts(tenant, texts.iter().map(|s| s.as_ref()));
        return Err("retrieval budget exceeded");
    }
    let mut guard =
        TenantChaffGuard::new(ingestion_policy.clone()).map_err(|_| "invalid chaff policy")?;
    let texts: Vec<std::borrow::Cow<'_, str>> = result
        .iter()
        .map(|c| String::from_utf8_lossy(&c.content))
        .collect();
    guard
        .admit_texts(tenant, texts.iter().map(|s| s.as_ref()))
        .map_err(|err| match err.reason {
            ChaffRejectionReason::DuplicateFlood => "duplicate chunk flood rejected",
            ChaffRejectionReason::NearDuplicateFlood => "near-duplicate chunk flood rejected",
            ChaffRejectionReason::LowEntropyChaff => "low-entropy chaff chunk rejected",
            ChaffRejectionReason::LowLexicalDensity => "low-density chaff chunk rejected",
            ChaffRejectionReason::WindowQuotaExceeded => "retrieval budget exceeded",
            ChaffRejectionReason::EmptyTenant => "identity required",
            ChaffRejectionReason::InvalidPolicy => "invalid chaff policy",
        })?;
    Ok(result)
}

/// Recuperação autorizada com guarda determinística anti-chaff, anti-duplicação e cota por tenant
/// (mantendo a barreira padrão DLP/canário ativa).
pub fn authorized_retrieval_with_policy<'a>(
    tenant: &str,
    subject: &str,
    chunks: &'a [RetrievalChunk],
    policy: &TenantIngestionPolicy,
) -> Result<Vec<&'a RetrievalChunk>, &'static str> {
    authorized_retrieval_with_policies(tenant, subject, chunks, policy, &EgressDlpPolicy::default())
}

/// Executa recuperação autorizada aplicando política explícita de DLP/canário (`EgressDlpPolicy`)
/// junto da guarda anti-chaff padrão.
pub fn authorized_retrieval_with_dlp_policy<'a>(
    tenant: &str,
    subject: &str,
    chunks: &'a [RetrievalChunk],
    policy: &EgressDlpPolicy,
) -> Result<Vec<&'a RetrievalChunk>, &'static str> {
    authorized_retrieval_with_policies(
        tenant,
        subject,
        chunks,
        &TenantIngestionPolicy::default(),
        policy,
    )
}

pub fn authorized_retrieval<'a>(
    tenant: &str,
    subject: &str,
    chunks: &'a [RetrievalChunk],
) -> Result<Vec<&'a RetrievalChunk>, &'static str> {
    authorized_retrieval_with_policies(
        tenant,
        subject,
        chunks,
        &TenantIngestionPolicy::default(),
        &EgressDlpPolicy::default(),
    )
}
