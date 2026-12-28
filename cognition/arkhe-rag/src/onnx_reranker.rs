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

use crate::onnx_features::{
    encode_token_pairs, extract_pair_features_prepared_with_scratch, FeatureScratch, PreparedQuery,
};
pub use crate::onnx_features::{extract_pair_features, CROSS_ENCODER_FEATURE_DIM};
use crate::retrieval::{
    normalize_sha256_hex, AsyncReranker, Bm25Index, Hit, PinnedRerankerModel, Reranker,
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
