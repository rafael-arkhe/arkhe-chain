//! Hybrid search over an explicit immutable invariant-text snapshot.
//! Dense hits must match that snapshot exactly. Roots are local commitments,
//! not authenticated ontology versions or externally anchored checkpoints.
use crate::pipeline::{ChunkStore, RetrievalBatch, StoredChunk};
use arkhe_core::{canonical::encode_value, Digest32};
use arkhe_rag::retrieval::{
    Bm25Index, CalibratedScoreReranker, CrossEncoderHttpReranker, CrossEncoderRequest,
    CrossEncoderResponse, CrossEncoderTransport, Document, Hit, HybridRetriever, OverlapReranker,
    Reranker,
};
use arkhe_verify_core::mmr::{
    verify_inclusion_proof_bytes_checked, InclusionProof as MmrInclusionProof, Mmr,
};
pub use arkhe_verify_core::snapshot_checkpoint::{
    SignedSnapshotCheckpoint, SnapshotCheckpointTrust,
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

fn cross_encoder_runtime() -> Result<&'static tokio::runtime::Runtime, String> {
    static RUNTIME: OnceLock<Result<tokio::runtime::Runtime, String>> = OnceLock::new();
    RUNTIME
        .get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("arkhe-reranker-http")
                .enable_all()
                .build()
                .map_err(|e| format!("falha ao inicializar runtime HTTP do cross-encoder: {e}"))
        })
        .as_ref()
        .map_err(Clone::clone)
}

async fn send_cross_encoder_request(
    client: &reqwest::Client,
    endpoint: &str,
    allow_loopback: bool,
    bearer_token: Option<&str>,
    request: &CrossEncoderRequest,
    w3c_headers: &[(&'static str, String)],
) -> Result<CrossEncoderResponse, String> {
    let validated = crate::validate_outbound_url(endpoint, allow_loopback)
        .map_err(|e| format!("ARKHE_RERANKER_URL rejeitada: {e}"))?;
    let mut req = client.post(validated).json(request);
    if let Some(token) = bearer_token {
        req = req.bearer_auth(token);
    }
    let mut http_req = req
        .build()
        .map_err(|e| format!("falha ao chamar cross-encoder HTTP: {e}"))?;
    for (name, value) in w3c_headers {
        if let (Ok(header_name), Ok(header_value)) = (
            reqwest::header::HeaderName::from_bytes(name.as_bytes()),
            reqwest::header::HeaderValue::from_str(value),
        ) {
            if !http_req.headers().contains_key(&header_name) {
                http_req.headers_mut().insert(header_name, header_value);
            }
        }
    }
    let resp = client
        .execute(http_req)
        .await
        .map_err(|e| format!("falha ao chamar cross-encoder HTTP: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "cross-encoder HTTP retornou status {}",
            resp.status()
        ));
    }
    resp.json::<CrossEncoderResponse>()
        .await
        .map_err(|e| format!("JSON inválido retornado pelo cross-encoder HTTP: {e}"))
}

/// Erro explícito retornado quando [`ReqwestCrossEncoderTransport`] exige um
/// handle Tokio ativo (por exemplo, dentro de `tokio::task::spawn_blocking`)
/// e é invocado fora de um runtime Tokio.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CrossEncoderRuntimeError {
    /// Nenhum handle de runtime Tokio ativo foi encontrado na thread atual.
    MissingTokioHandle,
}

impl std::fmt::Display for CrossEncoderRuntimeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingTokioHandle => write!(
                f,
                "ReqwestCrossEncoderTransport::score exige execução sob um handle Tokio ativo (ex.: tokio::task::spawn_blocking)"
            ),
        }
    }
}

impl std::error::Error for CrossEncoderRuntimeError {}

/// Transporte HTTP/HTTPS com cliente `reqwest::Client` assíncrono/pooled compartilhado,
/// endurecido contra SSRF (`SafeEgressResolver` + `Policy::none()`).
///
/// # Contrato de Execução
///
/// A implementação síncrona de [`CrossEncoderTransport::score`] exige execução sob um
/// handle Tokio ativo (tipicamente dentro de `tokio::task::spawn_blocking`), reutilizando
/// o runtime existente sem criar um runtime secundário dedicado. Invocações fora de um
/// runtime Tokio falham fechado com [`CrossEncoderRuntimeError::MissingTokioHandle`].
pub struct ReqwestCrossEncoderTransport {
    endpoint: String,
    timeout: Duration,
    bearer_token: Option<String>,
    allow_loopback: bool,
    client: reqwest::Client,
}

impl ReqwestCrossEncoderTransport {
    /// Obtém o handle do runtime Tokio ativo exigido por [`CrossEncoderTransport::score`],
    /// falhando fechado com [`CrossEncoderRuntimeError::MissingTokioHandle`] caso a thread
    /// atual não esteja associada a um runtime Tokio.
    pub fn current_runtime_handle() -> Result<tokio::runtime::Handle, CrossEncoderRuntimeError> {
        tokio::runtime::Handle::try_current()
            .map_err(|_| CrossEncoderRuntimeError::MissingTokioHandle)
    }

    pub fn new(
        endpoint: impl Into<String>,
        timeout: Duration,
        bearer_token: Option<String>,
    ) -> Result<Self, String> {
        Self::new_with_policy(
            endpoint,
            timeout,
            bearer_token,
            crate::allow_loopback_upstreams_from_env(),
        )
    }

    /// Constrói transporte HTTP do cross-encoder com política explícita de egress
    /// (`SafeEgressResolver` + `Policy::none()`) e pool de conexões persistente.
    pub fn new_with_policy(
        endpoint: impl Into<String>,
        timeout: Duration,
        bearer_token: Option<String>,
        allow_loopback: bool,
    ) -> Result<Self, String> {
        if timeout.is_zero() {
            return Err("timeout do cross-encoder HTTP deve ser maior que zero".into());
        }
        let endpoint = endpoint.into().trim().to_string();
        let validated = crate::validate_outbound_url(&endpoint, allow_loopback)
            .map_err(|e| format!("ARKHE_RERANKER_URL rejeitada: {e}"))?;
        let _ = cross_encoder_runtime()?;
        let client = crate::build_egress_client(timeout, allow_loopback, None)
            .map_err(|e| format!("falha ao construir cliente HTTP do cross-encoder: {e}"))?;
        Ok(Self {
            endpoint: validated.to_string(),
            timeout,
            bearer_token,
            allow_loopback,
            client,
        })
    }

    /// Constrói transporte HTTP reutilizando um `reqwest::Client` já configurado com pool persistente.
    pub fn with_client(
        endpoint: impl Into<String>,
        timeout: Duration,
        bearer_token: Option<String>,
        allow_loopback: bool,
        client: reqwest::Client,
    ) -> Result<Self, String> {
        let endpoint = endpoint.into().trim().to_string();
        crate::validate_outbound_url(&endpoint, allow_loopback)
            .map_err(|e| format!("ARKHE_RERANKER_URL rejeitada: {e}"))?;
        Ok(Self {
            endpoint,
            timeout,
            bearer_token,
            allow_loopback,
            client,
        })
    }

    /// Retorna referência ao cliente HTTP pooled compartilhado.
    pub fn client(&self) -> &reqwest::Client {
        &self.client
    }

    /// Define se o resolvedor/validador anti-SSRF permite loopback (apenas dev/teste),
    /// reconstruindo o cliente HTTP pooled quando a política muda.
    pub fn with_allow_loopback(mut self, allow_loopback: bool) -> Self {
        if self.allow_loopback != allow_loopback {
            self.allow_loopback = allow_loopback;
            if let Ok(client) = crate::build_egress_client(self.timeout, allow_loopback, None) {
                self.client = client;
            }
        }
        self
    }

    /// Executa a chamada HTTP do cross-encoder de forma assíncrona sobre o cliente pooled compartilhado.
    pub async fn score_async(
        &self,
        request: &CrossEncoderRequest,
    ) -> Result<CrossEncoderResponse, String> {
        let w3c_headers = arkhe_telemetry::current_w3c_headers();
        send_cross_encoder_request(
            &self.client,
            &self.endpoint,
            self.allow_loopback,
            self.bearer_token.as_deref(),
            request,
            &w3c_headers,
        )
        .await
    }
}

impl CrossEncoderTransport for ReqwestCrossEncoderTransport {
    fn score(&self, request: &CrossEncoderRequest) -> Result<CrossEncoderResponse, String> {
        let client = self.client.clone();
        let endpoint = self.endpoint.clone();
        let allow_loopback = self.allow_loopback;
        let bearer_token = self.bearer_token.clone();
        let payload = request.clone();
        let w3c_headers = arkhe_telemetry::current_w3c_headers();
        let rt = cross_encoder_runtime()?;
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        rt.spawn(async move {
            let result = send_cross_encoder_request(
                &client,
                &endpoint,
                allow_loopback,
                bearer_token.as_deref(),
                &payload,
                &w3c_headers,
            )
            .await;
            let _ = tx.send(result);
        });
        rx.recv()
            .map_err(|_| "tarefa HTTP do cross-encoder foi cancelada".to_string())?
    }
}

/// Constrói o `Reranker` configurado por variáveis de ambiente:
/// - `ARKHE_RERANKER=calibrated` (padrão): [`CalibratedScoreReranker`] determinístico;
/// - `ARKHE_RERANKER=overlap`: [`OverlapReranker`];
/// - `ARKHE_RERANKER=http`: [`CrossEncoderHttpReranker`] com fallback calibrado determinístico;
/// - `ARKHE_RERANKER=http-fail-closed`: [`CrossEncoderHttpReranker`] sem fallback (fail-closed).
pub fn reranker_from_env() -> Result<Arc<dyn Reranker>, String> {
    let mode = std::env::var("ARKHE_RERANKER").unwrap_or_else(|_| "calibrated".into());
    match mode.trim() {
        "" | "calibrated" => Ok(Arc::new(CalibratedScoreReranker::default())),
        "overlap" => Ok(Arc::new(OverlapReranker)),
        "http" | "http-fail-closed" => {
            let endpoint = std::env::var("ARKHE_RERANKER_URL")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .ok_or_else(|| {
                    format!("ARKHE_RERANKER={mode} exige ARKHE_RERANKER_URL configurado")
                })?;
            let allow_loopback = crate::allow_loopback_upstreams_from_env();
            crate::validate_outbound_url(&endpoint, allow_loopback)
                .map_err(|e| format!("ARKHE_RERANKER_URL rejeitada: {e}"))?;
            let timeout_ms: u64 = std::env::var("ARKHE_RERANKER_TIMEOUT_MS")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .map(|v| {
                    v.trim()
                        .parse::<u64>()
                        .map_err(|_| format!("ARKHE_RERANKER_TIMEOUT_MS inválido: {v}"))
                })
                .transpose()?
                .unwrap_or(3_000);
            let timeout = Duration::from_millis(timeout_ms);
            let bearer_token = std::env::var("ARKHE_RERANKER_TOKEN")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty());
            let transport = Arc::new(ReqwestCrossEncoderTransport::new_with_policy(
                endpoint.clone(),
                timeout,
                bearer_token.clone(),
                allow_loopback,
            )?);
            let mut reranker =
                CrossEncoderHttpReranker::new(endpoint, timeout)?.with_transport(transport);
            if let Some(token) = bearer_token {
                reranker = reranker.with_bearer_token(token);
            }
            if mode.trim() == "http" {
                reranker = reranker.with_calibrated_fallback();
            }
            Ok(Arc::new(reranker))
        }
        other => Err(format!("ARKHE_RERANKER desconhecido: {other}")),
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InclusionProof {
    pub root: [u8; 32],
    pub leaf_index: usize,
    pub leaf_count: usize,
    pub proof: MmrInclusionProof,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChunkEvidence {
    pub tenant_id: String,
    pub id: String,
    pub text: String,
    pub content_digest: Digest32,
    pub inclusion_proof: InclusionProof,
    /// Optional signed corpus snapshot checkpoint authenticating `inclusion_proof.root`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_checkpoint: Option<SignedSnapshotCheckpoint>,
}

fn leaf(tenant: &str, id: &str, text: &str) -> Vec<u8> {
    let mut bytes = b"AKG:INVARIANT:RETRIEVAL-CHUNK:v1\0".to_vec();
    bytes.extend(encode_value(
        &serde_json::json!({"tenant_id": tenant, "id": id, "text": text}),
    ));
    bytes
}

impl ChunkEvidence {
    /// Caller must obtain the expected root through an independently trusted channel.
    pub fn verify(&self, tenant: &str, expected_root: &[u8; 32]) -> bool {
        let bytes = leaf(&self.tenant_id, &self.id, &self.text);
        self.tenant_id == tenant
            && &self.inclusion_proof.root == expected_root
            && self.content_digest == Digest32::blake3(b"AKG:INVARIANT:CHUNK-DIGEST:v1\0", &bytes)
            && self.inclusion_proof.proof.total_leaves == self.inclusion_proof.leaf_count as u64
            && self.inclusion_proof.proof.leaf_index == self.inclusion_proof.leaf_index as u64
            && verify_inclusion_proof_bytes_checked(
                &bytes,
                &self.inclusion_proof.proof,
                expected_root,
            )
            .is_ok()
    }

    /// Enforce signed corpus snapshot checkpoint verification before trusting any
    /// MMR inclusion proof. Rejects missing, unsigned, untrusted, or mismatched checkpoints.
    pub fn verify_with_checkpoint(
        &self,
        tenant: &str,
        trust: &SnapshotCheckpointTrust,
    ) -> Result<(), String> {
        let checkpoint = self.snapshot_checkpoint.as_ref().ok_or_else(|| {
            "unauthenticated MMR root: missing signed snapshot checkpoint".to_string()
        })?;
        checkpoint.verify(
            tenant,
            &self.inclusion_proof.root,
            Some(self.inclusion_proof.leaf_count),
            trust,
        )?;
        if !self.verify(tenant, &checkpoint.mmr_root) {
            return Err("invalid MMR inclusion proof for authenticated snapshot checkpoint".into());
        }
        Ok(())
    }
}

fn build_chunk_evidence(
    snapshot: &TenantSnapshot,
    tenant: &str,
    hit: Hit,
) -> Result<(StoredChunk, ChunkEvidence), String> {
    let document = snapshot
        .retriever
        .lexical
        .document(&hit.id)
        .ok_or("unknown fused document")?;
    let position = snapshot
        .positions
        .get(&hit.id)
        .copied()
        .ok_or("unknown fused document")?;
    let proof = snapshot
        .mmr
        .generate_proof(position)
        .map_err(|e| format!("inclusion: {e:?}"))?;
    let chunk = StoredChunk {
        tenant_id: tenant.into(),
        id: hit.id.clone(),
        text: document.text.clone(),
    };
    let evidence = ChunkEvidence {
        tenant_id: tenant.into(),
        id: hit.id,
        text: document.text.clone(),
        content_digest: snapshot.content_digests[position],
        inclusion_proof: InclusionProof {
            root: snapshot.root,
            leaf_index: position,
            leaf_count: snapshot.leaf_count,
            proof,
        },
        snapshot_checkpoint: snapshot.checkpoint.clone(),
    };
    Ok((chunk, evidence))
}

struct TenantSnapshot {
    retriever: HybridRetriever,
    leaf_count: usize,
    mmr: Mmr,
    content_digests: Vec<Digest32>,
    positions: BTreeMap<String, usize>,
    root: [u8; 32],
    checkpoint: Option<SignedSnapshotCheckpoint>,
}

pub struct InvariantRetriever<S> {
    dense: S,
    snapshots: BTreeMap<String, Arc<TenantSnapshot>>,
    reranker: Arc<dyn Reranker>,
}

impl<S: ChunkStore> InvariantRetriever<S> {
    pub fn new(
        dense: S,
        corpus: Vec<StoredChunk>,
        k1: f64,
        b: f64,
        rrf_constant: u32,
        candidates: usize,
    ) -> Result<Self, String> {
        // Validate configuration even when the snapshot is empty.
        HybridRetriever::new(Bm25Index::new(vec![], k1, b)?, rrf_constant, candidates)?;
        if corpus.len() > 10_000 {
            return Err("invariant snapshot exceeds 10000 chunks".into());
        }
        let mut tenants = BTreeMap::<String, Vec<Document>>::new();
        for chunk in corpus {
            if chunk.tenant_id.trim().is_empty() || chunk.text.len() > 1_048_576 {
                return Err("invalid tenant or chunk exceeds 1 MiB".into());
            }
            tenants
                .entry(chunk.tenant_id)
                .or_default()
                .push(Document::new(chunk.id, chunk.text));
        }
        let mut snapshots = BTreeMap::new();
        for (tenant, documents) in tenants {
            let index = Bm25Index::new(documents, k1, b)?;
            let positions = index
                .documents()
                .enumerate()
                .map(|(i, d)| (d.id.clone(), i))
                .collect();
            let leaves: Vec<_> = index
                .documents()
                .map(|d| leaf(&tenant, &d.id, &d.text))
                .collect();
            let leaf_count = leaves.len();
            let content_digests: Vec<Digest32> = leaves
                .iter()
                .map(|bytes| Digest32::blake3(b"AKG:INVARIANT:CHUNK-DIGEST:v1\0", bytes))
                .collect();
            let mmr = Mmr::from_raw_leaves(&leaves);
            let root = mmr.root();
            snapshots.insert(
                tenant,
                Arc::new(TenantSnapshot {
                    retriever: HybridRetriever::new(index, rrf_constant, candidates)?,
                    leaf_count,
                    mmr,
                    content_digests,
                    positions,
                    root,
                    checkpoint: None,
                }),
            );
        }
        Ok(Self {
            dense,
            snapshots,
            reranker: Arc::new(CalibratedScoreReranker::default()),
        })
    }

    /// Substitui o `Reranker` aplicado após a fusão RRF.
    pub fn with_reranker(mut self, reranker: Arc<dyn Reranker>) -> Self {
        self.reranker = reranker;
        self
    }

    /// Attach signed corpus snapshot checkpoints (keyed by tenant id) verified against `trust`.
    /// Rejects any checkpoint that fails signature verification or does not match the local snapshot root.
    pub fn with_signed_checkpoints(
        mut self,
        checkpoints: BTreeMap<String, SignedSnapshotCheckpoint>,
        trust: &SnapshotCheckpointTrust,
    ) -> Result<Self, String> {
        for (tenant, snapshot) in &mut self.snapshots {
            let cp = checkpoints
                .get(tenant)
                .ok_or_else(|| format!("missing signed snapshot checkpoint for tenant {tenant}"))?;
            let snapshot = Arc::get_mut(snapshot)
                .ok_or_else(|| "snapshot compartilhado não pode ser mutado".to_string())?;
            cp.verify(tenant, &snapshot.root, Some(snapshot.leaf_count), trust)?;
            snapshot.checkpoint = Some(cp.clone());
        }
        Ok(self)
    }

    pub fn snapshot_root(&self, tenant: &str) -> Option<[u8; 32]> {
        self.snapshots.get(tenant).map(|s| s.root)
    }

    pub fn snapshot_leaf_count(&self, tenant: &str) -> Option<usize> {
        self.snapshots.get(tenant).map(|s| s.leaf_count)
    }

    pub fn snapshot_checkpoint(&self, tenant: &str) -> Option<&SignedSnapshotCheckpoint> {
        self.snapshots
            .get(tenant)
            .and_then(|s| s.checkpoint.as_ref())
    }

    /// Isola o estágio de reranking via `tokio::task::spawn_blocking` para nunca
    /// bloquear workers assíncronos do runtime Tokio durante chamadas HTTP ou CPU.
    async fn rerank_isolated(
        &self,
        snapshot: &Arc<TenantSnapshot>,
        query: &str,
        fused: Vec<Hit>,
    ) -> Result<Vec<Hit>, String> {
        let reranker = Arc::clone(&self.reranker);
        let snapshot = Arc::clone(snapshot);
        let query_owned = query.to_string();
        tokio::task::spawn_blocking(move || {
            reranker.rerank(&query_owned, fused, &snapshot.retriever.lexical)
        })
        .await
        .map_err(|e| format!("tarefa de reranking falhou: {e}"))?
    }

    async fn search(&self, tenant: &str, query: &str, k: usize) -> Result<RetrievalBatch, String> {
        if tenant.trim().is_empty() {
            return Err("tenant_id is required".into());
        }
        let mut batch = RetrievalBatch {
            chunks: vec![],
            evidence: vec![],
        };
        if k == 0 || query.trim().is_empty() {
            return Ok(batch);
        }
        let Some(snapshot) = self.snapshots.get(tenant) else {
            return Ok(batch);
        };
        let dense = match tokio::time::timeout(
            std::time::Duration::from_secs(5),
            self.dense
                .retrieve(tenant, query, snapshot.retriever.candidate_limit()),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err("dense retrieval timed out".into()),
        };
        if let Ok(chunks) = &dense {
            if chunks.len() > snapshot.retriever.candidate_limit() {
                return Err("dense ranker exceeded candidate limit".into());
            }
            for chunk in chunks {
                if chunk.tenant_id != tenant
                    || snapshot
                        .retriever
                        .lexical
                        .document(&chunk.id)
                        .is_none_or(|d| d.text != chunk.text)
                {
                    return Err("dense evidence differs from tenant invariant snapshot".into());
                }
            }
        } else {
            tracing::warn!("invariant retrieval degraded to lexical: dense ranker unavailable");
        }
        let dense_ids = dense.map(|chunks| chunks.into_iter().map(|c| c.id).collect());
        let fused = snapshot.retriever.retrieve(query, dense_ids)?;
        let mut ranked = self.rerank_isolated(snapshot, query, fused).await?;
        ranked.truncate(k);
        if ranked.is_empty() {
            return Ok(batch);
        }
        for hit in ranked {
            let (chunk, evidence) = build_chunk_evidence(snapshot, tenant, hit)?;
            batch.chunks.push(chunk);
            batch.evidence.push(evidence);
        }
        Ok(batch)
    }
}

#[async_trait]
impl<S: ChunkStore> ChunkStore for InvariantRetriever<S> {
    async fn retrieve(
        &self,
        tenant: &str,
        query: &str,
        k: usize,
    ) -> Result<Vec<StoredChunk>, String> {
        Ok(self.search(tenant, query, k).await?.chunks)
    }
    async fn retrieve_evidenced(
        &self,
        tenant: &str,
        query: &str,
        k: usize,
    ) -> Result<RetrievalBatch, String> {
        self.search(tenant, query, k).await
    }
}
