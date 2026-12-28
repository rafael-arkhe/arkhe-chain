//! Reranker cross-encoder local baseado em ONNX Runtime (`ort`) com verificação fail-closed por SHA-256.
//!
//! Compilado apenas sob a feature `cross-encoder-onnx`. Substitui [`crate::retrieval::OverlapReranker`]
//! quando ativado via [`crate::retrieval::default_reranker`], exigindo um artefato `.onnx` externo
//! verificado por digest `SHA-256` antes da carga na sessão `ort`.

use async_trait::async_trait;
use ort::environment::Environment;
use ort::session::Session;
use ort::value::Tensor;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, TryLockError};

use crate::retrieval::{
    normalize_sha256_hex, tokenize, AsyncReranker, Bm25Index, Hit, PinnedRerankerModel, Reranker,
    RerankerError, DEFAULT_RERANKER_MAX_SEQ_LEN,
};

static ORT_ENVIRONMENT: OnceLock<Result<Environment, String>> = OnceLock::new();

fn shared_ort_environment() -> Result<Environment, RerankerError> {
    match ORT_ENVIRONMENT.get_or_init(|| {
        ort::init()
            .with_name("arkhe-rag-cross-encoder")
            .build()
            .map_err(|err| err.to_string())
    }) {
        Ok(env) => Ok(env.clone()),
        Err(msg) => Err(RerankerError::Inference(msg.clone())),
    }
}

/// Dimensão do vetor de features estruturais/lexicais para o cross-encoder ONNX canônico.
pub const CROSS_ENCODER_FEATURE_DIM: usize = 8;

/// Tamanho padrão do pool bounded de sessões ONNX Runtime (compatibilidade de memória).
pub const DEFAULT_SESSION_POOL_SIZE: usize = 1;

/// Configuração de execução do [`OnnxCrossEncoderReranker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OnnxRerankerConfig {
    /// Comprimento máximo de sequência para grafos cross-encoder baseados em tokens.
    pub max_seq_len: usize,
    /// Quantidade de sessões `ort` pré-alocadas no pool bounded (`>= 1`).
    pub session_pool_size: usize,
}

impl Default for OnnxRerankerConfig {
    fn default() -> Self {
        Self {
            max_seq_len: DEFAULT_RERANKER_MAX_SEQ_LEN,
            session_pool_size: DEFAULT_SESSION_POOL_SIZE,
        }
    }
}

impl OnnxRerankerConfig {
    /// Define o comprimento máximo de sequência para grafos baseados em tokens.
    pub fn with_max_seq_len(mut self, max_seq_len: usize) -> Self {
        self.max_seq_len = max_seq_len;
        self
    }

    /// Define o tamanho do pool bounded de sessões `ort`.
    pub fn with_session_pool_size(mut self, session_pool_size: usize) -> Self {
        self.session_pool_size = session_pool_size;
        self
    }

    /// Valida a configuração em modo fail-closed.
    pub fn validate(&self) -> Result<(), RerankerError> {
        if self.max_seq_len == 0 {
            return Err(RerankerError::Inference(
                "max_seq_len deve ser maior que zero".into(),
            ));
        }
        if self.session_pool_size == 0 {
            return Err(RerankerError::Inference(
                "session_pool_size deve ser maior que zero".into(),
            ));
        }
        Ok(())
    }
}

/// Modo de entrada detectado automaticamente a partir do grafo ONNX carregado no `ort`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum OnnxInputMode {
    /// Grafo recebe tensor `f32` `[batch, 8]` (ex.: `input` ou `features`).
    FeatureVector { input_name: String },
    /// Grafo cross-encoder transformer recebe `input_ids`, `attention_mask` e opcionalmente `token_type_ids`.
    TokenIds { has_token_type_ids: bool },
}

/// Pool bounded de sessões `ort` pré-alocadas na inicialização (sem alocação dinâmica em runtime).
struct SessionPool {
    slots: Box<[Mutex<Session>]>,
    next_slot: AtomicUsize,
}

impl SessionPool {
    fn from_bytes(bytes: &[u8], pool_size: usize) -> Result<Self, RerankerError> {
        if pool_size == 0 {
            return Err(RerankerError::Inference(
                "session_pool_size deve ser maior que zero".into(),
            ));
        }
        let env = shared_ort_environment()?;
        let mut slots = Vec::with_capacity(pool_size);
        for _ in 0..pool_size {
            let session = Session::builder(&env)
                .map_err(|err| RerankerError::Inference(err.to_string()))?
                .with_intra_threads(1)
                .map_err(|err| RerankerError::Inference(err.to_string()))?
                .commit_from_memory(bytes)
                .map_err(|err| RerankerError::Inference(err.to_string()))?;
            slots.push(Mutex::new(session));
        }
        Ok(Self {
            slots: slots.into_boxed_slice(),
            next_slot: AtomicUsize::new(0),
        })
    }

    fn len(&self) -> usize {
        self.slots.len()
    }

    fn acquire(&self) -> Result<MutexGuard<'_, Session>, RerankerError> {
        let len = self.slots.len();
        let start = self.next_slot.fetch_add(1, Ordering::Relaxed) % len;
        for offset in 0..len {
            let idx = (start + offset) % len;
            match self.slots[idx].try_lock() {
                Ok(guard) => return Ok(guard),
                Err(TryLockError::WouldBlock) => continue,
                Err(TryLockError::Poisoned(_)) => {
                    return Err(RerankerError::Inference(
                        "mutex da sessão ort envenenado".into(),
                    ));
                }
            }
        }
        self.slots[start]
            .lock()
            .map_err(|_| RerankerError::Inference("mutex da sessão ort envenenado".into()))
    }
}

/// Reranker cross-encoder local executado via ONNX Runtime (`ort`) sobre artefato pinado por SHA-256.
pub struct OnnxCrossEncoderReranker {
    pool: Arc<SessionPool>,
    model_sha256: String,
    input_mode: OnnxInputMode,
    max_seq_len: usize,
}

impl OnnxCrossEncoderReranker {
    /// Lê o modelo ONNX do disco, valida o digest SHA-256 em modo fail-closed e inicializa a sessão `ort`
    /// com `session_pool_size = 1` (default para compatibilidade de memória).
    pub fn from_pin(pin: &PinnedRerankerModel) -> Result<Self, RerankerError> {
        Self::from_pin_with_pool_size(pin, DEFAULT_SESSION_POOL_SIZE)
    }

    /// Lê o modelo ONNX do disco, valida o digest SHA-256 em modo fail-closed e inicializa o pool bounded
    /// de sessões `ort` com `session_pool_size` sessões pré-alocadas.
    pub fn from_pin_with_pool_size(
        pin: &PinnedRerankerModel,
        session_pool_size: usize,
    ) -> Result<Self, RerankerError> {
        let config = OnnxRerankerConfig {
            max_seq_len: pin.max_seq_len(),
            session_pool_size,
        };
        config.validate()?;
        let (bytes, digest) = pin.read_and_verify()?;
        Self::from_verified_bytes(&bytes, digest, config)
    }

    /// Valida o digest SHA-256 de `bytes` em memória e inicializa a sessão `ort` com `session_pool_size = 1`.
    pub fn from_bytes(
        bytes: &[u8],
        expected_sha256: &str,
        max_seq_len: usize,
    ) -> Result<Self, RerankerError> {
        Self::from_bytes_with_config(
            bytes,
            expected_sha256,
            OnnxRerankerConfig {
                max_seq_len,
                session_pool_size: DEFAULT_SESSION_POOL_SIZE,
            },
        )
    }

    /// Valida o digest SHA-256 de `bytes` em memória e inicializa o reranker conforme `config`.
    pub fn from_bytes_with_config(
        bytes: &[u8],
        expected_sha256: &str,
        config: OnnxRerankerConfig,
    ) -> Result<Self, RerankerError> {
        config.validate()?;
        let normalized = normalize_sha256_hex(expected_sha256)?;
        let actual = crate::citation::sha256_hex(bytes);
        if actual != normalized {
            return Err(RerankerError::Sha256Mismatch {
                expected: normalized,
                actual,
            });
        }
        Self::from_verified_bytes(bytes, actual, config)
    }

    fn from_verified_bytes(
        bytes: &[u8],
        verified_sha256: String,
        config: OnnxRerankerConfig,
    ) -> Result<Self, RerankerError> {
        let mut pool = SessionPool::from_bytes(bytes, config.session_pool_size)?;
        let first_session = pool.slots[0]
            .get_mut()
            .map_err(|_| RerankerError::Inference("mutex da sessão ort envenenado".into()))?;
        let input_names: Vec<String> = first_session
            .inputs()
            .iter()
            .map(|inp| inp.name().to_string())
            .collect();

        let input_mode = if input_names.iter().any(|n| n == "input_ids")
            && input_names.iter().any(|n| n == "attention_mask")
        {
            OnnxInputMode::TokenIds {
                has_token_type_ids: input_names.iter().any(|n| n == "token_type_ids"),
            }
        } else if let Some(first) = input_names.first() {
            OnnxInputMode::FeatureVector {
                input_name: first.clone(),
            }
        } else {
            return Err(RerankerError::Inference(
                "grafo ONNX do reranker não declara tensores de entrada".into(),
            ));
        };

        Ok(Self {
            pool: Arc::new(pool),
            model_sha256: verified_sha256,
            input_mode,
            max_seq_len: config.max_seq_len,
        })
    }

    /// Retorna o digest SHA-256 hexadecimal verificado do modelo ONNX carregado.
    pub fn model_sha256(&self) -> &str {
        &self.model_sha256
    }

    /// Retorna a quantidade de sessões `ort` configuradas no pool bounded.
    pub fn session_pool_size(&self) -> usize {
        self.pool.len()
    }

    /// Pontua pares `(query, documento)` diretamente via inferência ONNX Runtime (`ort`).
    pub fn score_pairs(&self, query: &str, documents: &[&str]) -> Result<Vec<f64>, RerankerError> {
        score_pairs_with_pool(
            &self.pool,
            &self.input_mode,
            self.max_seq_len,
            query,
            documents,
        )
    }

    /// Reordena `hits` usando inferência cross-encoder ONNX com validação fail-closed.
    pub fn rerank_checked(
        &self,
        query: &str,
        hits: Vec<Hit>,
        index: &Bm25Index,
    ) -> Result<Vec<Hit>, RerankerError> {
        if hits.is_empty() {
            return Ok(hits);
        }
        let mut docs = Vec::with_capacity(hits.len());
        for hit in &hits {
            let document = index
                .document(&hit.id)
                .ok_or_else(|| RerankerError::UnknownDocument(hit.id.clone()))?;
            docs.push(document.text.as_str());
        }
        let scores = self.score_pairs(query, &docs)?;
        rank_hits_with_scores(hits, scores)
    }
}

fn score_pairs_with_pool(
    pool: &SessionPool,
    input_mode: &OnnxInputMode,
    max_seq_len: usize,
    query: &str,
    documents: &[&str],
) -> Result<Vec<f64>, RerankerError> {
    if documents.is_empty() {
        return Ok(Vec::new());
    }
    let batch = documents.len();

    // Pré-processamento e construção de tensores ocorrem fora de qualquer lock de sessão.
    let inputs = match input_mode {
        OnnxInputMode::FeatureVector { input_name } => {
            let prepared = PreparedQuery::new(query);
            let mut scratch = FeatureScratch::default();
            let mut flat = Vec::with_capacity(batch * CROSS_ENCODER_FEATURE_DIM);
            for doc in documents {
                flat.extend_from_slice(&extract_pair_features_prepared_with_scratch(
                    &prepared,
                    doc,
                    &mut scratch,
                ));
            }
            let tensor = Tensor::from_array(([batch, CROSS_ENCODER_FEATURE_DIM], flat))
                .map_err(|err| RerankerError::Inference(err.to_string()))?;
            vec![(input_name.as_str(), tensor.into_dyn())]
        }
        OnnxInputMode::TokenIds { has_token_type_ids } => {
            let encoded = encode_token_pairs(query, documents, max_seq_len);
            let seq_len = encoded.seq_len;
            let ids_tensor = Tensor::from_array(([batch, seq_len], encoded.input_ids))
                .map_err(|err| RerankerError::Inference(err.to_string()))?;
            let mask_tensor = Tensor::from_array(([batch, seq_len], encoded.attention_mask))
                .map_err(|err| RerankerError::Inference(err.to_string()))?;
            let mut inputs = vec![
                ("input_ids", ids_tensor.into_dyn()),
                ("attention_mask", mask_tensor.into_dyn()),
            ];
            if *has_token_type_ids {
                let types_tensor = Tensor::from_array(([batch, seq_len], encoded.token_type_ids))
                    .map_err(|err| RerankerError::Inference(err.to_string()))?;
                inputs.push(("token_type_ids", types_tensor.into_dyn()));
            }
            inputs
        }
    };

    let raw_scores: Vec<f32> = {
        let mut session = pool.acquire()?;
        let outputs = session
            .run(inputs)
            .map_err(|err| RerankerError::Inference(err.to_string()))?;
        extract_batch_scores(&outputs, batch)?
    };

    let mut scores = Vec::with_capacity(batch);
    for (idx, val) in raw_scores.into_iter().enumerate() {
        let score = f64::from(val);
        if !score.is_finite() {
            return Err(RerankerError::NonFiniteScore {
                doc_id: format!("index:{idx}"),
            });
        }
        scores.push(score);
    }
    Ok(scores)
}

fn rank_hits_with_scores(hits: Vec<Hit>, scores: Vec<f64>) -> Result<Vec<Hit>, RerankerError> {
    let mut ranked: Vec<(usize, Hit)> = hits
        .into_iter()
        .zip(scores)
        .enumerate()
        .map(|(orig_idx, (mut hit, score))| {
            hit.score = score;
            (orig_idx, hit)
        })
        .collect();

    for (_, hit) in &ranked {
        if !hit.score.is_finite() {
            return Err(RerankerError::NonFiniteScore {
                doc_id: hit.id.clone(),
            });
        }
    }

    ranked.sort_by(|(idx_a, a), (idx_b, b)| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| idx_a.cmp(idx_b))
            .then_with(|| a.id.cmp(&b.id))
    });

    Ok(ranked.into_iter().map(|(_, hit)| hit).collect())
}

impl Reranker for OnnxCrossEncoderReranker {
    fn rerank(&self, query: &str, hits: Vec<Hit>, index: &Bm25Index) -> Result<Vec<Hit>, String> {
        self.rerank_checked(query, hits, index)
            .map_err(String::from)
    }
}

#[async_trait]
impl AsyncReranker for OnnxCrossEncoderReranker {
    fn model_sha256(&self) -> Option<&str> {
        Some(&self.model_sha256)
    }

    async fn rerank_async(
        &self,
        query: &str,
        hits: Vec<Hit>,
        index: &Bm25Index,
    ) -> Result<Vec<Hit>, String> {
        if hits.is_empty() {
            return Ok(hits);
        }
        let mut docs = Vec::with_capacity(hits.len());
        for hit in &hits {
            let document = index
                .document(&hit.id)
                .ok_or_else(|| String::from(RerankerError::UnknownDocument(hit.id.clone())))?;
            docs.push(document.text.clone());
        }

        let pool = Arc::clone(&self.pool);
        let input_mode = self.input_mode.clone();
        let max_seq_len = self.max_seq_len;
        let query_owned = query.to_owned();

        tokio::task::spawn_blocking(move || {
            let doc_refs: Vec<&str> = docs.iter().map(String::as_str).collect();
            let scores =
                score_pairs_with_pool(&pool, &input_mode, max_seq_len, &query_owned, &doc_refs)?;
            rank_hits_with_scores(hits, scores)
        })
        .await
        .map_err(|err| {
            String::from(RerankerError::Inference(format!(
                "falha na tarefa blocking de inferência ONNX: {err}"
            )))
        })?
        .map_err(String::from)
    }
}

fn extract_batch_scores(
    outputs: &ort::session::SessionOutputs<'_>,
    batch: usize,
) -> Result<Vec<f32>, RerankerError> {
    if outputs.len() == 0 {
        return Err(RerankerError::Inference(
            "sessão ONNX não retornou nenhum tensor de saída".into(),
        ));
    }
    let (shape, data) = outputs[0]
        .try_extract_tensor::<f32>()
        .map_err(|err| RerankerError::Inference(err.to_string()))?;

    let dims: Vec<usize> = shape.iter().map(|&d| d.max(0) as usize).collect();
    if dims.is_empty() || dims[0] != batch {
        return Err(RerankerError::Inference(format!(
            "dimensão de lote inesperada na saída ONNX: esperado {batch}, obtido {dims:?}"
        )));
    }
    let stride = if dims.len() == 1 {
        1
    } else {
        dims[1..].iter().product::<usize>().max(1)
    };
    if data.len() < batch * stride {
        return Err(RerankerError::Inference(
            "tensor de saída ONNX truncado em relação ao tamanho do lote".into(),
        ));
    }

    let mut scores = Vec::with_capacity(batch);
    for i in 0..batch {
        // Para saída [batch, 1] lê índice 0; para saída [batch, 2] (irrelevante, relevante) lê o logit positivo (última coluna).
        let col = if stride == 1 { 0 } else { stride - 1 };
        scores.push(data[i * stride + col]);
    }
    Ok(scores)
}

/// Máscara dos 42 bits inferiores (2 caracteres de 21 bits) para deslocamento incremental do trigrama.
const TRIGRAM_SHIFT_MASK: u64 = (1u64 << 42) - 1;

#[inline]
fn pack_trigram(c0: char, c1: char, c2: char) -> u64 {
    // Cada valor escalar Unicode (`char`) cabe em 21 bits (0..=0x10FFFF < 2^21),
    // portanto 3 caracteres cabem sem colisões nos 63 bits inferiores de `u64`.
    (u64::from(u32::from(c0)) << 42) | (u64::from(u32::from(c1)) << 21) | u64::from(u32::from(c2))
}

/// Trigramas de caracteres pré-computados em `Vec<u64>` ordenado sem tabelas hash.
enum CharTrigrams {
    Empty,
    Short1(char),
    Short2([char; 2]),
    /// Trigramas empacotados em 21 bits por `char` (`u64`), ordenados e sem duplicatas.
    Grams(Vec<u64>),
}

impl CharTrigrams {
    fn from_normalized(s: &str) -> Self {
        let mut chars = s.chars();
        let Some(c0) = chars.next() else {
            return Self::Empty;
        };
        let Some(c1) = chars.next() else {
            return Self::Short1(c0);
        };
        let Some(c2) = chars.next() else {
            return Self::Short2([c0, c1]);
        };
        let mut grams = Vec::with_capacity(s.len().saturating_sub(2));
        let mut key = pack_trigram(c0, c1, c2);
        grams.push(key);
        for ch in chars {
            key = ((key & TRIGRAM_SHIFT_MASK) << 21) | u64::from(u32::from(ch));
            grams.push(key);
        }
        grams.sort_unstable();
        grams.dedup();
        Self::Grams(grams)
    }
}

/// Representação pré-computada de uma `query` para reutilização em todo o lote de documentos.
pub(crate) struct PreparedQuery {
    token_count: usize,
    unique_tokens: Vec<String>,
    unique_bigram_ids: Vec<(u32, u32)>,
    norm_query: String,
    trigrams: CharTrigrams,
}

impl PreparedQuery {
    /// Pré-computa tokens, conjuntos, bigramas e trigramas de uma `query` uma única vez por lote.
    pub(crate) fn new(query: &str) -> Self {
        let q_tokens = tokenize(query);
        let token_count = q_tokens.len();
        if token_count == 0 {
            return Self {
                token_count: 0,
                unique_tokens: Vec::new(),
                unique_bigram_ids: Vec::new(),
                norm_query: String::new(),
                trigrams: CharTrigrams::Empty,
            };
        }

        let norm_query = q_tokens.join(" ");
        let trigrams = CharTrigrams::from_normalized(&norm_query);

        let mut unique_tokens = q_tokens.clone();
        unique_tokens.sort_unstable();
        unique_tokens.dedup();

        let unique_bigram_ids = if token_count >= 2 {
            let mut ids = Vec::with_capacity(token_count - 1);
            let mut prev_id = unique_tokens
                .binary_search(&q_tokens[0])
                .expect("token da query presente em unique_tokens")
                as u32;
            for tok in &q_tokens[1..] {
                let cur_id = unique_tokens
                    .binary_search(tok)
                    .expect("token da query presente em unique_tokens")
                    as u32;
                ids.push((prev_id, cur_id));
                prev_id = cur_id;
            }
            ids.sort_unstable();
            ids.dedup();
            ids
        } else {
            Vec::new()
        };

        Self {
            token_count,
            unique_tokens,
            unique_bigram_ids,
            norm_query,
            trigrams,
        }
    }
}

/// Buffers reutilizáveis no loop de lote para extração de features sem realocações por documento.
#[derive(Default)]
pub(crate) struct FeatureScratch {
    norm_doc: String,
    token_spans: Vec<(usize, usize)>,
    unmatched_spans: Vec<(usize, usize)>,
    q_tf: Vec<u32>,
    q_prefix_seen: Vec<bool>,
    bigram_seen: Vec<bool>,
    doc_trigrams: Vec<u64>,
}

/// Normaliza `document` em passagem única para `scratch.norm_doc` e registra spans em `scratch.token_spans`,
/// preservando paridade exata com `tokenize(document)` e `d_tokens.join(" ")`.
fn normalize_document_into_scratch(document: &str, scratch: &mut FeatureScratch) {
    scratch.norm_doc.clear();
    scratch.token_spans.clear();

    for raw_tok in document
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
    {
        if !scratch.norm_doc.is_empty() {
            scratch.norm_doc.push(' ');
        }
        let start = scratch.norm_doc.len();
        if raw_tok.is_ascii() {
            for b in raw_tok.bytes() {
                scratch.norm_doc.push(b.to_ascii_lowercase() as char);
            }
        } else if !raw_tok.contains('Σ') {
            for ch in raw_tok.chars() {
                for lc in ch.to_lowercase() {
                    scratch.norm_doc.push(lc);
                }
            }
        } else {
            // Preserva o mapeamento sensível ao contexto de sigma final grego (`Σ` -> `ς`).
            scratch.norm_doc.push_str(&raw_tok.to_lowercase());
        }
        let end = scratch.norm_doc.len();
        scratch.token_spans.push((start, end));
    }
}

/// Extrai 8 features determinísticas para um par `(PreparedQuery, documento)` reutilizando `scratch`.
pub(crate) fn extract_pair_features_prepared_with_scratch(
    prepared: &PreparedQuery,
    document: &str,
    scratch: &mut FeatureScratch,
) -> [f32; CROSS_ENCODER_FEATURE_DIM] {
    if prepared.token_count == 0 {
        return [0.0; CROSS_ENCODER_FEATURE_DIM];
    }
    normalize_document_into_scratch(document, scratch);
    let d_token_count = scratch.token_spans.len();
    if d_token_count == 0 {
        return [0.0; CROSS_ENCODER_FEATURE_DIM];
    }

    let q_uniq_len = prepared.unique_tokens.len();
    scratch.q_tf.clear();
    scratch.q_tf.resize(q_uniq_len, 0);
    scratch.q_prefix_seen.clear();
    scratch.q_prefix_seen.resize(q_uniq_len, false);
    scratch.bigram_seen.clear();
    scratch
        .bigram_seen
        .resize(prepared.unique_bigram_ids.len(), false);
    scratch.unmatched_spans.clear();

    let has_q_bigrams = !prepared.unique_bigram_ids.is_empty() && d_token_count >= 2;
    let mut prev_q_id: Option<u32> = None;

    for (idx, &(start, end)) in scratch.token_spans.iter().enumerate() {
        let tok = &scratch.norm_doc[start..end];
        if let Ok(q_id) = prepared
            .unique_tokens
            .binary_search_by(|q| q.as_str().cmp(tok))
        {
            scratch.q_tf[q_id] += 1;
            if idx < 16 {
                scratch.q_prefix_seen[q_id] = true;
            }
            let cur_id = q_id as u32;
            if has_q_bigrams {
                if let Some(p_id) = prev_q_id {
                    if let Ok(b_idx) = prepared.unique_bigram_ids.binary_search(&(p_id, cur_id)) {
                        scratch.bigram_seen[b_idx] = true;
                    }
                }
            }
            prev_q_id = Some(cur_id);
        } else {
            prev_q_id = None;
            scratch.unmatched_spans.push((start, end));
        }
    }

    let norm_doc = scratch.norm_doc.as_str();
    scratch
        .unmatched_spans
        .sort_unstable_by(|&(a0, a1), &(b0, b1)| norm_doc[a0..a1].cmp(&norm_doc[b0..b1]));
    scratch
        .unmatched_spans
        .dedup_by(|&mut (a0, a1), &mut (b0, b1)| norm_doc[a0..a1] == norm_doc[b0..b1]);

    let q_unique_len = q_uniq_len as f32;
    let mut intersection = 0usize;
    let mut tf_sat_sum = 0.0f32;
    for &count in &scratch.q_tf {
        if count > 0 {
            intersection += 1;
            let tf = count as f32;
            tf_sat_sum += tf / (tf + 1.0);
        }
    }

    let doc_unique_count = intersection + scratch.unmatched_spans.len();
    let query_coverage = intersection as f32 / q_unique_len;
    let doc_precision = intersection as f32 / doc_unique_count as f32;
    let tf_saturation = tf_sat_sum / q_unique_len;

    let bigram_overlap = if has_q_bigrams {
        let shared = scratch.bigram_seen.iter().filter(|&&seen| seen).count();
        shared as f32 / prepared.unique_bigram_ids.len() as f32
    } else {
        0.0
    };

    let exact_substring =
        if !prepared.norm_query.is_empty() && norm_doc.contains(&prepared.norm_query) {
            1.0
        } else {
            0.0
        };

    let prefix_hits = scratch.q_prefix_seen.iter().filter(|&&seen| seen).count();
    let prefix_hit = prefix_hits as f32 / q_unique_len;

    let min_len = prepared.token_count.min(d_token_count) as f32;
    let max_len = prepared.token_count.max(d_token_count) as f32;
    let length_balance = min_len / max_len;

    let char_trigram_jaccard =
        char_trigram_jaccard_prepared(&prepared.trigrams, norm_doc, &mut scratch.doc_trigrams);

    [
        query_coverage,
        doc_precision,
        tf_saturation,
        bigram_overlap,
        exact_substring,
        prefix_hit,
        length_balance,
        char_trigram_jaccard,
    ]
}

/// Extrai 8 features determinísticas para um par `(PreparedQuery, documento)` destinadas ao cross-encoder ONNX.
pub(crate) fn extract_pair_features_prepared(
    prepared: &PreparedQuery,
    document: &str,
) -> [f32; CROSS_ENCODER_FEATURE_DIM] {
    let mut scratch = FeatureScratch::default();
    extract_pair_features_prepared_with_scratch(prepared, document, &mut scratch)
}

/// Extrai 8 features determinísticas para um par `(query, documento)` destinadas ao cross-encoder ONNX.
pub fn extract_pair_features(query: &str, document: &str) -> [f32; CROSS_ENCODER_FEATURE_DIM] {
    let prepared = PreparedQuery::new(query);
    extract_pair_features_prepared(&prepared, document)
}

fn char_trigram_jaccard_prepared(
    q_trigrams: &CharTrigrams,
    doc_norm: &str,
    doc_trigrams: &mut Vec<u64>,
) -> f32 {
    let mut chars = doc_norm.chars();
    let Some(c0) = chars.next() else {
        return 0.0;
    };
    let Some(c1) = chars.next() else {
        return match q_trigrams {
            CharTrigrams::Short1(q0) if *q0 == c0 => 1.0,
            _ => 0.0,
        };
    };
    let Some(c2) = chars.next() else {
        return match q_trigrams {
            CharTrigrams::Short2([q0, q1]) if *q0 == c0 && *q1 == c1 => 1.0,
            _ => 0.0,
        };
    };

    let CharTrigrams::Grams(q_grams) = q_trigrams else {
        return 0.0;
    };

    doc_trigrams.clear();
    let mut key = pack_trigram(c0, c1, c2);
    doc_trigrams.push(key);
    for ch in chars {
        key = ((key & TRIGRAM_SHIFT_MASK) << 21) | u64::from(u32::from(ch));
        doc_trigrams.push(key);
    }
    doc_trigrams.sort_unstable();
    doc_trigrams.dedup();

    let mut inter = 0usize;
    let mut qi = 0usize;
    let mut di = 0usize;
    while qi < q_grams.len() && di < doc_trigrams.len() {
        match q_grams[qi].cmp(&doc_trigrams[di]) {
            std::cmp::Ordering::Less => qi += 1,
            std::cmp::Ordering::Greater => di += 1,
            std::cmp::Ordering::Equal => {
                inter += 1;
                qi += 1;
                di += 1;
            }
        }
    }

    let union = q_grams.len() + doc_trigrams.len() - inter;
    inter as f32 / union as f32
}

pub(crate) struct EncodedTokenBatch {
    pub(crate) seq_len: usize,
    pub(crate) input_ids: Vec<i64>,
    pub(crate) attention_mask: Vec<i64>,
    pub(crate) token_type_ids: Vec<i64>,
}

fn hash_token_id(token: &str) -> i64 {
    // Mapeia determinística e positivamente para a faixa [1000, 30000) compatível com vocabulários BERT/MiniLM.
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in token.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    1000 + (hash % 29_000) as i64
}

pub(crate) fn encode_token_pairs(
    query: &str,
    documents: &[&str],
    max_seq_len: usize,
) -> EncodedTokenBatch {
    let cap = max_seq_len.max(4);
    let q_ids: Vec<i64> = tokenize(query)
        .into_iter()
        .take(cap / 2 - 1)
        .map(|t| hash_token_id(&t))
        .collect();

    let mut sequences: Vec<(Vec<i64>, Vec<i64>)> = Vec::with_capacity(documents.len());
    let mut max_len = 2usize;

    for doc in documents {
        let mut ids = Vec::with_capacity(cap);
        let mut types = Vec::with_capacity(cap);
        // [CLS] = 101, [SEP] = 102
        ids.push(101);
        types.push(0);
        for &id in &q_ids {
            if ids.len() + 2 >= cap {
                break;
            }
            ids.push(id);
            types.push(0);
        }
        ids.push(102);
        types.push(0);

        for tok in tokenize(doc) {
            if ids.len() + 1 >= cap {
                break;
            }
            ids.push(hash_token_id(&tok));
            types.push(1);
        }
        ids.push(102);
        types.push(1);
        max_len = max_len.max(ids.len());
        sequences.push((ids, types));
    }

    let batch = sequences.len();
    let mut input_ids = vec![0i64; batch * max_len];
    let mut attention_mask = vec![0i64; batch * max_len];
    let mut token_type_ids = vec![0i64; batch * max_len];

    for (row, (ids, types)) in sequences.into_iter().enumerate() {
        let offset = row * max_len;
        for (col, (&id, &ty)) in ids.iter().zip(types.iter()).enumerate() {
            input_ids[offset + col] = id;
            attention_mask[offset + col] = 1;
            token_type_ids[offset + col] = ty;
        }
    }

    EncodedTokenBatch {
        seq_len: max_len,
        input_ids,
        attention_mask,
        token_type_ids,
    }
}

// ---- Codificador determinístico de ModelProto ONNX (IR v8, opset 17) para fixture canônica ----

fn push_varint(buf: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        buf.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn push_len_delimited(buf: &mut Vec<u8>, field_num: u64, payload: &[u8]) {
    push_varint(buf, (field_num << 3) | 2);
    push_varint(buf, payload.len() as u64);
    buf.extend_from_slice(payload);
}

fn encode_tensor_proto(name: &str, dims: &[usize], data: &[f32]) -> Vec<u8> {
    let mut buf = Vec::new();
    for &d in dims {
        push_varint(&mut buf, 1 << 3);
        push_varint(&mut buf, d as u64);
    }
    // data_type = 1 (FLOAT)
    push_varint(&mut buf, 2 << 3);
    push_varint(&mut buf, 1);
    let mut raw = Vec::with_capacity(data.len() * 4);
    for &v in data {
        raw.extend_from_slice(&v.to_le_bytes());
    }
    push_len_delimited(&mut buf, 8, name.as_bytes());
    push_len_delimited(&mut buf, 9, &raw);
    buf
}

fn encode_node_proto(op_type: &str, inputs: &[&str], outputs: &[&str]) -> Vec<u8> {
    let mut buf = Vec::new();
    for inp in inputs {
        push_len_delimited(&mut buf, 1, inp.as_bytes());
    }
    for out in outputs {
        push_len_delimited(&mut buf, 2, out.as_bytes());
    }
    push_len_delimited(&mut buf, 4, op_type.as_bytes());
    buf
}

fn encode_dim_param(param: &str) -> Vec<u8> {
    let mut dim = Vec::new();
    // TensorShapeProto.Dimension.dim_param = field 2
    push_len_delimited(&mut dim, 2, param.as_bytes());
    dim
}

fn encode_dim_value(value: u64) -> Vec<u8> {
    let mut dim = Vec::new();
    // TensorShapeProto.Dimension.dim_value = field 1
    push_varint(&mut dim, 1 << 3);
    push_varint(&mut dim, value);
    dim
}

fn encode_value_info_f32_2d(name: &str, batch_param: &str, cols: u64) -> Vec<u8> {
    let mut shape = Vec::new();
    push_len_delimited(&mut shape, 1, &encode_dim_param(batch_param));
    push_len_delimited(&mut shape, 1, &encode_dim_value(cols));

    let mut tensor_type = Vec::new();
    // elem_type = 1 (FLOAT)
    push_varint(&mut tensor_type, 1 << 3);
    push_varint(&mut tensor_type, 1);
    // shape = field 2
    push_len_delimited(&mut tensor_type, 2, &shape);

    let mut type_proto = Vec::new();
    // TypeProto.tensor_type = field 1
    push_len_delimited(&mut type_proto, 1, &tensor_type);

    let mut value_info = Vec::new();
    push_len_delimited(&mut value_info, 1, name.as_bytes());
    push_len_delimited(&mut value_info, 2, &type_proto);
    value_info
}

fn encode_opset_import(version: u64) -> Vec<u8> {
    let mut opset = Vec::new();
    // OperatorSetIdProto.version = field 2 (domain "" = padrão ONNX)
    push_varint(&mut opset, 2 << 3);
    push_varint(&mut opset, version);
    opset
}

/// Constrói o artefato ONNX canônico (`ModelProto`, IR v8, opset 17) de cross-encoder para
/// testes reproduzíveis e avaliação nightly com verificação SHA-256 real via `ort`.
pub fn build_canonical_cross_encoder_onnx_bytes() -> Vec<u8> {
    // Matriz de pesos W [8, 1] para as 8 features cross-encoder.
    let weights: [f32; CROSS_ENCODER_FEATURE_DIM] = [
        3.2, // query_coverage
        1.4, // doc_precision
        2.0, // tf_saturation
        2.5, // bigram_overlap
        1.8, // exact_substring
        1.0, // prefix_hit
        0.4, // length_balance
        1.5, // char_trigram_jaccard
    ];
    let bias: [f32; 1] = [-1.5];

    let mut graph = Vec::new();
    let gemm = encode_node_proto("Gemm", &["input", "W", "B"], &["scores"]);
    push_len_delimited(&mut graph, 1, &gemm);
    push_len_delimited(&mut graph, 2, b"arkhe_cross_encoder_reranker_v1");

    let w_proto = encode_tensor_proto("W", &[CROSS_ENCODER_FEATURE_DIM, 1], &weights);
    let b_proto = encode_tensor_proto("B", &[1], &bias);
    push_len_delimited(&mut graph, 5, &w_proto);
    push_len_delimited(&mut graph, 5, &b_proto);

    let input_vi = encode_value_info_f32_2d("input", "batch", CROSS_ENCODER_FEATURE_DIM as u64);
    let output_vi = encode_value_info_f32_2d("scores", "batch", 1);
    push_len_delimited(&mut graph, 11, &input_vi);
    push_len_delimited(&mut graph, 12, &output_vi);

    let mut model = Vec::new();
    // ir_version = 8
    push_varint(&mut model, 1 << 3);
    push_varint(&mut model, 8);
    push_len_delimited(&mut model, 2, b"arkhe-rag-cross-encoder");
    push_len_delimited(&mut model, 7, &graph);
    push_len_delimited(&mut model, 8, &encode_opset_import(17));
    model
}

/// Retorna o digest SHA-256 hexadecimal do artefato ONNX canônico do cross-encoder.
pub fn canonical_cross_encoder_onnx_sha256() -> String {
    crate::citation::sha256_hex(&build_canonical_cross_encoder_onnx_bytes())
}

/// Constrói o reranker cross-encoder canônico em memória validando seu SHA-256.
pub fn build_canonical_cross_encoder_reranker() -> Result<OnnxCrossEncoderReranker, RerankerError> {
    let bytes = build_canonical_cross_encoder_onnx_bytes();
    let digest = crate::citation::sha256_hex(&bytes);
    OnnxCrossEncoderReranker::from_bytes(&bytes, &digest, DEFAULT_RERANKER_MAX_SEQ_LEN)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    fn reference_char_trigram_similarity(a: &str, b: &str) -> f32 {
        let grams = |s: &str| -> BTreeSet<String> {
            let chars: Vec<char> = s.chars().collect();
            if chars.len() < 3 {
                let mut single = BTreeSet::new();
                if !s.is_empty() {
                    single.insert(s.to_string());
                }
                return single;
            }
            chars
                .windows(3)
                .map(|w| w.iter().collect::<String>())
                .collect()
        };
        let ga = grams(a);
        let gb = grams(b);
        if ga.is_empty() || gb.is_empty() {
            return 0.0;
        }
        let inter = ga.intersection(&gb).count() as f32;
        let union = ga.union(&gb).count() as f32;
        inter / union
    }

    fn reference_extract_pair_features(
        query: &str,
        document: &str,
    ) -> [f32; CROSS_ENCODER_FEATURE_DIM] {
        let q_tokens = tokenize(query);
        let d_tokens = tokenize(document);
        if q_tokens.is_empty() || d_tokens.is_empty() {
            return [0.0; CROSS_ENCODER_FEATURE_DIM];
        }

        let q_set: BTreeSet<&str> = q_tokens.iter().map(String::as_str).collect();
        let d_set: BTreeSet<&str> = d_tokens.iter().map(String::as_str).collect();
        let intersection = q_set.intersection(&d_set).count();

        let query_coverage = intersection as f32 / q_set.len() as f32;
        let doc_precision = intersection as f32 / d_set.len() as f32;

        let mut doc_tf: BTreeMap<&str, usize> = BTreeMap::new();
        for tok in &d_tokens {
            *doc_tf.entry(tok.as_str()).or_insert(0) += 1;
        }
        let tf_saturation = q_set
            .iter()
            .map(|term| {
                let tf = *doc_tf.get(term).unwrap_or(&0) as f32;
                tf / (tf + 1.0)
            })
            .sum::<f32>()
            / q_set.len() as f32;

        let bigram_overlap = if q_tokens.len() >= 2 && d_tokens.len() >= 2 {
            let q_bigrams: BTreeSet<(&str, &str)> = q_tokens
                .windows(2)
                .map(|w| (w[0].as_str(), w[1].as_str()))
                .collect();
            let d_bigrams: BTreeSet<(&str, &str)> = d_tokens
                .windows(2)
                .map(|w| (w[0].as_str(), w[1].as_str()))
                .collect();
            q_bigrams.intersection(&d_bigrams).count() as f32 / q_bigrams.len() as f32
        } else {
            0.0
        };

        let norm_q = q_tokens.join(" ");
        let norm_d = d_tokens.join(" ");
        let exact_substring = if !norm_q.is_empty() && norm_d.contains(&norm_q) {
            1.0
        } else {
            0.0
        };

        let prefix_set: BTreeSet<&str> = d_tokens.iter().take(16).map(String::as_str).collect();
        let prefix_hit = q_set.intersection(&prefix_set).count() as f32 / q_set.len() as f32;

        let min_len = q_tokens.len().min(d_tokens.len()) as f32;
        let max_len = q_tokens.len().max(d_tokens.len()) as f32;
        let length_balance = min_len / max_len;

        let char_trigram_jaccard = reference_char_trigram_similarity(&norm_q, &norm_d);

        [
            query_coverage,
            doc_precision,
            tf_saturation,
            bigram_overlap,
            exact_substring,
            prefix_hit,
            length_balance,
            char_trigram_jaccard,
        ]
    }

    #[test]
    fn test_prepared_query_features_parity_and_unicode() {
        let long_query = "política de governança auditoria criptográfica consenso distribuição latência segurança conformidade LGPD aprovação pagamento verificação assinatura recibo evidência";
        let long_doc = "Relatório completo de auditoria e política de governança criptográfica com consenso determinístico, latência controlada, segurança ponta a ponta, conformidade LGPD, aprovação de pagamento, verificação de assinatura, recibo imutável e evidência auditável em produção com termos extras repetidos pagamento pagamento governança.";

        let cases: &[(&str, &str)] = &[
            // Vazias e apenas pontuação
            ("", ""),
            ("", "documento com texto"),
            ("consulta", ""),
            ("!!! --- ...", "documento válido"),
            ("consulta válida", "!!! ???"),
            // Strings curtas (< 3 caracteres)
            ("a", "a"),
            ("a", "b"),
            ("a", "ab"),
            ("ab", "ab"),
            ("ab", "cd"),
            ("ai", "ai models e reranking"),
            ("ai models", "ai"),
            ("a b", "a b c"),
            // Unicode acentuado em pt-BR e multi-byte
            ("é", "É"),
            ("çã", "ÇÃ"),
            ("çã", "ça"),
            (
                "aprovação pagamento ação",
                "Aprovação de pagamento e ação jurídica com revisão de aprovação.",
            ),
            (
                "coração nação café",
                "O café da nação aquece o coração e a atenção à legislação.",
            ),
            ("東京 テスト", "東京 テスト 検索 モデル"),
            ("λ", "λ"),
            ("αβ", "αβγ"),
            // Sigma final grego (mapeamento sensível ao contexto em str::to_lowercase)
            ("ΟΣ", "ος"),
            ("ΛΟΓΟΣ", "λογος auditoria"),
            // Planos suplementares Unicode (> 0xFFFF): U+1F600, CJK Ext B, Deseret, Mathematical Alphanumeric
            (
                "aprovação \u{1F600} pagamento",
                "Aprovação \u{1F600} de pagamento válido",
            ),
            ("\u{1F600}", "\u{1F600}"),
            ("𝐀𝐁𝐂 𠀀𠀁𠀂", "𝐀𝐁𝐂 𠀀𠀁𠀂 𝐀𝐁𝐂 auditoria"),
            ("𐐀𐐁𐐂", "𐐨𐐩𐐪 𐐀𐐁𐐂"),
            ("\u{20000}", "\u{20000}"),
            ("\u{20000}\u{20001}", "\u{20000}\u{20001}"),
            ("\u{20000}\u{20001}", "\u{20000}\u{20002}"),
            (
                "\u{20000}\u{20001}\u{20002}\u{20003}",
                "\u{20000}\u{20001}\u{20002}\u{20003} \u{20004}\u{20005}\u{20006}",
            ),
            (
                "\u{20000}\u{20001}\u{20002}\u{20000}\u{20001}\u{20002}",
                "\u{20000}\u{20001}\u{20002}\u{20003}",
            ),
            (
                "\u{10400}\u{10401}\u{10402}\u{10403}",
                "\u{10428}\u{10429}\u{1042A}\u{1042B}",
            ),
            (
                "café \u{1D400}\u{1D401}\u{1D402}\u{1D403} \u{20000}\u{20001}\u{20002}",
                "café \u{1D400}\u{1D401}\u{1D402}\u{1D403} auditoria \u{20000}\u{20001}\u{20002}",
            ),
            // Anti-colisão de 16 bits: mesmos 16 bits inferiores ('a','b','c' vs U+20061..U+20063)
            ("abc", "\u{20061}\u{20062}\u{20063}"),
            // Tokens repetidos na query e no documento
            ("pagar pagar recibo", "pagar recibo pagar recibo auditoria"),
            ("a b a b", "a b c a b"),
            // Consultas e documentos longos (> 16 tokens para exercitar prefix_hit)
            (long_query, long_doc),
            (long_query, "documento curto sem sobreposição relevante"),
            (
                "termo ausente no prefixo",
                "um dois três quatro cinco seis sete oito nove dez onze doze treze quatorze quinze dezesseis termo ausente no prefixo",
            ),
        ];

        // Reutilização do mesmo FeatureScratch em todo o lote (ordem direta e reversa)
        let mut shared_scratch = FeatureScratch::default();
        for &(query, doc) in cases.iter().chain(cases.iter().rev()) {
            let expected = reference_extract_pair_features(query, doc);
            let prepared = PreparedQuery::new(query);
            let actual_scratch =
                extract_pair_features_prepared_with_scratch(&prepared, doc, &mut shared_scratch);
            let actual_prepared = extract_pair_features_prepared(&prepared, doc);
            let actual_wrapper = extract_pair_features(query, doc);

            for idx in 0..CROSS_ENCODER_FEATURE_DIM {
                assert!(
                    (expected[idx] - actual_scratch[idx]).abs() <= 1e-6,
                    "divergência com scratch em feature[{idx}] para query={query:?}, doc={doc:?}: esperado={}, obtido={}",
                    expected[idx],
                    actual_scratch[idx]
                );
                assert_eq!(
                    actual_wrapper[idx].to_bits(),
                    actual_scratch[idx].to_bits(),
                    "divergência bit-a-bit entre extract_pair_features e extract_pair_features_prepared_with_scratch em feature[{idx}] para query={query:?}, doc={doc:?}"
                );
                assert_eq!(
                    actual_prepared[idx].to_bits(),
                    actual_scratch[idx].to_bits(),
                    "divergência bit-a-bit entre extract_pair_features_prepared e extract_pair_features_prepared_with_scratch em feature[{idx}] para query={query:?}, doc={doc:?}"
                );
            }
        }

        // Paridade direta de trigramas incluindo fronteira de 21 bits (char::MAX = U+10FFFF) e emojis.
        let direct_trigram_cases: &[(&str, &str)] = &[
            ("\u{1F600}", "\u{1F600}"),
            ("\u{1F600}a", "\u{1F600}a"),
            ("\u{1F600}a", "\u{1F600}b"),
            ("a\u{1F600}b", "a\u{1F600}b"),
            ("a\u{1F600}bc\u{1F600}d", "x\u{1F600}bc\u{1F600}y"),
            ("\u{1F600}\u{1F601}\u{1F602}", "\u{1F600}\u{1F601}\u{1F603}"),
            ("\u{10FFFF}a\u{1F600}", "\u{10FFFF}a\u{1F600}b"),
            (
                "\u{10FFFF}\u{10FFFE}\u{10FFFD}\u{10FFFC}",
                "\u{10FFFF}\u{10FFFE}\u{10FFFD}\u{10FFFB}",
            ),
            (
                "\u{10FFFF}\u{10FFFE}\u{10FFFD}",
                "\u{10FFFF}\u{10FFFE}\u{10FFFD}",
            ),
            ("\u{FFFF}\u{FFFE}\u{FFFD}", "\u{10FFFF}\u{10FFFE}\u{10FFFD}"),
            ("🚀🔥✨🌟", "🚀🔥✨🎯"),
            ("🚀🔥✨🚀🔥✨", "🚀🔥✨🌟"),
            ("🚀", "🚀"),
            ("🚀🔥", "🚀🔥"),
            ("🚀🔥", "🚀✨"),
        ];

        let mut doc_trigrams = Vec::new();
        for &(a, b) in direct_trigram_cases {
            let expected = reference_char_trigram_similarity(a, b);
            let q_trigrams = CharTrigrams::from_normalized(a);
            let actual = char_trigram_jaccard_prepared(&q_trigrams, b, &mut doc_trigrams);
            assert!(
                (expected - actual).abs() <= 1e-6,
                "divergência em char_trigram_jaccard_prepared para a={a:?}, b={b:?}: esperado={expected}, obtido={actual}"
            );
        }
    }
}
