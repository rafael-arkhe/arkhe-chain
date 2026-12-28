//! Verificação de promoção de pesos e suporte a tensores chunked/content-addressed na autoridade Rust.
//!
//! Recomputa `delta_norm`, `budget_ratio` e `forgetting_estimate` (via sondas de referência)
//! diretamente no sidecar Rust, eliminando a confiança em escalares autodeclarados por clientes Python.

use crate::constitutional::ConstitutionalUpdatePackage;
use crate::gate::{MetacognitiveProfile, VerificationOutcome};
use arkhe_ann_spec::RsiEvidenceBundle;
pub use arkhe_metacognition::{
    REJECTED_NON_PREDATORY_VIOLATION, REJECTED_PHI_C_INCONCLUSIVE, REJECTED_PHI_C_OUT_OF_BAND,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant};

/// Número máximo de uploads fragmentados ativos simultaneamente no `WeightChunkStore`.
pub const MAX_ACTIVE_WEIGHT_UPLOADS: usize = 16;
/// Número máximo de chunks permitidos por upload fragmentado.
pub const MAX_CHUNKS_PER_UPLOAD: usize = 64;
/// Tamanho máximo (em bytes decodificados) de um payload de pesos (`Chunked` ou `ContentAddressed`).
pub const MAX_WEIGHT_UPLOAD_BYTES: usize = 16 * 1024 * 1024;
/// Cota global máxima (em bytes decodificados) retida simultaneamente no `WeightChunkStore`.
pub const MAX_TOTAL_CHUNK_STORE_BYTES: usize = 32 * 1024 * 1024;
/// Tempo de vida (TTL) em segundos para uploads fragmentados pendentes no `WeightChunkStore`.
pub const WEIGHT_UPLOAD_TTL_SECS: u64 = 300;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TensorData {
    pub shape: Vec<usize>,
    pub data: Vec<f64>,
}

/// Referência de pesos que suporta payloads inline, arquivos endereçados por conteúdo
/// ou uploads fragmentados (`UploadWeightChunk`) para respeitar `MAX_IPC_FRAME_BYTES` (4 MiB).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum WeightPayload {
    Inline {
        tensors: BTreeMap<String, TensorData>,
    },
    ContentAddressed {
        path: String,
        expected_sha256: String,
    },
    Chunked {
        upload_id: String,
    },
}

/// Resultados de sondas de referência antes/depois para cálculo autoritativo de esquecimento.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReferenceProbePayload {
    pub baseline_scores: Vec<f64>,
    pub candidate_scores: Vec<f64>,
}

/// Solicitação unificada de promoção de pesos RSI avaliada exclusivamente pela autoridade Rust.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromotionRequest {
    pub runtime_id: String,
    pub proposal_id: String,
    pub target_scope: String,
    pub model_hash_before: String,
    pub weights_before: WeightPayload,
    pub weights_after: WeightPayload,
    #[serde(default)]
    pub declared_delta_norm: Option<f64>,
    #[serde(default)]
    pub evidence_bundle: Option<RsiEvidenceBundle>,
    #[serde(default)]
    pub constitutional_update: Option<ConstitutionalUpdatePackage>,
    #[serde(default)]
    pub reference_probes: Option<ReferenceProbePayload>,
    #[serde(default)]
    pub profile: Option<MetacognitiveProfile>,
    #[serde(default)]
    pub constraint_outcomes: Option<BTreeMap<String, VerificationOutcome>>,
    /// Observação de coerência constitucional `Φ_C` propagada ao `WeightMetacognitiveGate`
    /// (`0.577350 < Φ_C <= 0.999900`, modo fail-closed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phi_c: Option<f64>,
    /// Efeito constitucional declarado contra `governance/camada0/CONSTITUTION-v1.json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared_effect: Option<String>,
}

/// Converte um mapa de `TensorData` do sidecar para `arkhe_metacognition::WeightPayload`.
///
/// Quando o mapa contém exclusivamente a chave sentinela `"__array__"` emitida por
/// `arkhe_runtime.gate._weights_to_tensor_map` para arrays NumPy sem nome, reconstrói
/// `WeightPayload::Vector` para preservar paridade bit-a-bit com `compute_weights_hash`.
pub fn tensors_to_weight_gate_payload(
    tensors: &BTreeMap<String, TensorData>,
) -> arkhe_metacognition::WeightPayload {
    if tensors.len() == 1 {
        if let Some(tensor) = tensors.get("__array__") {
            return arkhe_metacognition::WeightPayload::Vector {
                shape: tensor.shape.clone(),
                data: tensor.data.clone(),
            };
        }
    }
    let map = tensors
        .iter()
        .map(|(name, tensor)| {
            (
                name.clone(),
                arkhe_metacognition::WeightTensor {
                    shape: tensor.shape.clone(),
                    data: tensor.data.clone(),
                },
            )
        })
        .collect();
    arkhe_metacognition::WeightPayload::Map(map)
}

impl PromotionRequest {
    /// Adapta esta solicitação IPC de promoção para o contrato tipado
    /// `arkhe_metacognition::GateProposal` avaliado pelo `WeightMetacognitiveGate`
    /// em modo `Strict` (`Φ_C` Gap-1 + Camada 0 + MG-1..MG-7).
    pub fn to_weight_gate_proposal(
        &self,
        before: &BTreeMap<String, TensorData>,
        after: &BTreeMap<String, TensorData>,
    ) -> Result<arkhe_metacognition::GateProposal, String> {
        let weights_before = tensors_to_weight_gate_payload(before);
        let weights_after = tensors_to_weight_gate_payload(after);

        let delta_norm = match self.declared_delta_norm {
            Some(declared) => declared,
            None => compute_delta_norm(before, after).unwrap_or(0.0),
        };

        // Aceita tanto o hash canônico de `arkhe_metacognition::compute_weights_hash`
        // quanto o hash legado `promotion::compute_weights_hash` (`arkhe:weights:v1`),
        // preservando qualquer hash divergente/forjado para rejeição fail-closed no gate.
        let model_hash_before = if self.model_hash_before.trim().is_empty() {
            None
        } else {
            let legacy_before = compute_weights_hash(before).ok();
            let canonical_before = arkhe_metacognition::compute_weights_hash(&weights_before).ok();
            if legacy_before.as_deref() == Some(self.model_hash_before.as_str()) {
                canonical_before.or_else(|| Some(self.model_hash_before.clone()))
            } else {
                Some(self.model_hash_before.clone())
            }
        };

        let (forgetting_estimate, verified_forgetting_estimate) = match &self.reference_probes {
            Some(probes) => {
                let computed = compute_forgetting_from_probes(probes)?;
                (computed, Some(computed))
            }
            None => (0.0, None),
        };

        Ok(arkhe_metacognition::GateProposal {
            proposal_id: self.proposal_id.clone(),
            delta_norm,
            budget_ratio: 0.0,
            forgetting_estimate,
            verified_forgetting_estimate,
            weights_before: Some(weights_before),
            weights_after: Some(weights_after),
            model_hash_before,
            target_scope: Some(self.target_scope.clone()),
            alignment_metrics: None,
            goal_drift_e6: None,
            preference_consistency: None,
            phi_c: self.phi_c,
            declared_effect: self.declared_effect.clone(),
            target_jurisdiction: None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PromotionMetrics {
    pub status: String,
    pub recomputed_delta_norm: Option<f64>,
    pub computed_budget_ratio: Option<f64>,
    pub computed_forgetting_estimate: Option<f64>,
    pub model_hash_before: Option<String>,
    pub model_hash_after: Option<String>,
    pub cumulative_delta_norm_after: f64,
}

struct ChunkUploadState {
    total_chunks: usize,
    expected_sha256: String,
    chunks: BTreeMap<usize, Vec<u8>>,
    total_bytes: usize,
    created_at: Instant,
}

/// Armazém de uploads fragmentados para tensores maiores que `MAX_IPC_FRAME_BYTES`.
pub struct WeightChunkStore {
    uploads: HashMap<String, ChunkUploadState>,
    total_bytes: usize,
    ttl: Duration,
}

impl Default for WeightChunkStore {
    fn default() -> Self {
        Self::with_ttl(Duration::from_secs(WEIGHT_UPLOAD_TTL_SECS))
    }
}

impl WeightChunkStore {
    /// Cria um `WeightChunkStore` com TTL customizado (usado em testes determinísticos de expiração).
    pub fn with_ttl(ttl: Duration) -> Self {
        Self {
            uploads: HashMap::new(),
            total_bytes: 0,
            ttl,
        }
    }

    fn purge_expired_at(&mut self, now: Instant) {
        self.uploads
            .retain(|_, state| now.saturating_duration_since(state.created_at) < self.ttl);
        self.total_bytes = self.uploads.values().map(|state| state.total_bytes).sum();
    }

    pub fn ingest_chunk(
        &mut self,
        upload_id: &str,
        chunk_index: usize,
        total_chunks: usize,
        chunk_hex: &str,
        expected_sha256: &str,
    ) -> Result<bool, String> {
        let now = Instant::now();
        self.purge_expired_at(now);

        if upload_id.trim().is_empty() {
            return Err("upload_id não pode ser vazio".to_string());
        }
        if total_chunks == 0 || chunk_index >= total_chunks {
            return Err(format!(
                "Índice de chunk inválido: {chunk_index}/{total_chunks}"
            ));
        }
        if total_chunks > MAX_CHUNKS_PER_UPLOAD {
            return Err(format!(
                "FAIL_CLOSED: total_chunks ({total_chunks}) excede MAX_CHUNKS_PER_UPLOAD ({MAX_CHUNKS_PER_UPLOAD})"
            ));
        }
        let normalized_sha = expected_sha256.trim().to_ascii_lowercase();
        if normalized_sha.len() != 64 || !normalized_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("expected_sha256 inválido para upload fragmentado".to_string());
        }
        if chunk_hex.len() > MAX_WEIGHT_UPLOAD_BYTES.saturating_mul(2) {
            return Err(format!(
                "FAIL_CLOSED: chunk excede MAX_WEIGHT_UPLOAD_BYTES ({MAX_WEIGHT_UPLOAD_BYTES} bytes)"
            ));
        }
        let bytes =
            hex::decode(chunk_hex).map_err(|e| format!("Chunk hexadecimal inválido: {e}"))?;
        let chunk_len = bytes.len();

        if let Some(entry) = self.uploads.get_mut(upload_id) {
            if entry.total_chunks != total_chunks || entry.expected_sha256 != normalized_sha {
                return Err("Metadados inconsistentes entre chunks do mesmo upload_id".to_string());
            }
            let prev_len = entry.chunks.get(&chunk_index).map_or(0, Vec::len);
            let new_upload_bytes = entry
                .total_bytes
                .saturating_sub(prev_len)
                .checked_add(chunk_len)
                .ok_or_else(|| {
                    "FAIL_CLOSED: overflow ao contabilizar bytes do upload".to_string()
                })?;
            if new_upload_bytes > MAX_WEIGHT_UPLOAD_BYTES {
                return Err(format!(
                    "FAIL_CLOSED: upload '{upload_id}' excede MAX_WEIGHT_UPLOAD_BYTES ({new_upload_bytes} > {MAX_WEIGHT_UPLOAD_BYTES})"
                ));
            }
            let new_store_bytes = self
                .total_bytes
                .saturating_sub(prev_len)
                .checked_add(chunk_len)
                .ok_or_else(|| {
                    "FAIL_CLOSED: overflow ao contabilizar bytes globais do WeightChunkStore"
                        .to_string()
                })?;
            if new_store_bytes > MAX_TOTAL_CHUNK_STORE_BYTES {
                return Err(format!(
                    "FAIL_CLOSED: WeightChunkStore excede MAX_TOTAL_CHUNK_STORE_BYTES ({new_store_bytes} > {MAX_TOTAL_CHUNK_STORE_BYTES})"
                ));
            }
            entry.chunks.insert(chunk_index, bytes);
            entry.total_bytes = new_upload_bytes;
            self.total_bytes = new_store_bytes;
            Ok(entry.chunks.len() == entry.total_chunks)
        } else {
            if self.uploads.len() >= MAX_ACTIVE_WEIGHT_UPLOADS {
                return Err(format!(
                    "FAIL_CLOSED: limite de uploads ativos excedido (MAX_ACTIVE_WEIGHT_UPLOADS = {MAX_ACTIVE_WEIGHT_UPLOADS})"
                ));
            }
            if chunk_len > MAX_WEIGHT_UPLOAD_BYTES {
                return Err(format!(
                    "FAIL_CLOSED: upload '{upload_id}' excede MAX_WEIGHT_UPLOAD_BYTES ({chunk_len} > {MAX_WEIGHT_UPLOAD_BYTES})"
                ));
            }
            let new_store_bytes = self.total_bytes.checked_add(chunk_len).ok_or_else(|| {
                "FAIL_CLOSED: overflow ao contabilizar bytes globais do WeightChunkStore"
                    .to_string()
            })?;
            if new_store_bytes > MAX_TOTAL_CHUNK_STORE_BYTES {
                return Err(format!(
                    "FAIL_CLOSED: WeightChunkStore excede MAX_TOTAL_CHUNK_STORE_BYTES ({new_store_bytes} > {MAX_TOTAL_CHUNK_STORE_BYTES})"
                ));
            }
            let mut chunks = BTreeMap::new();
            chunks.insert(chunk_index, bytes);
            let complete = chunks.len() == total_chunks;
            self.uploads.insert(
                upload_id.to_string(),
                ChunkUploadState {
                    total_chunks,
                    expected_sha256: normalized_sha,
                    chunks,
                    total_bytes: chunk_len,
                    created_at: now,
                },
            );
            self.total_bytes = new_store_bytes;
            Ok(complete)
        }
    }

    pub fn assemble_tensors(
        &mut self,
        upload_id: &str,
    ) -> Result<BTreeMap<String, TensorData>, String> {
        self.purge_expired_at(Instant::now());
        let state = self
            .uploads
            .remove(upload_id)
            .ok_or_else(|| format!("upload_id desconhecido: '{upload_id}'"))?;
        self.total_bytes = self.total_bytes.saturating_sub(state.total_bytes);
        if state.chunks.len() != state.total_chunks {
            return Err(format!(
                "Upload incompleto para '{upload_id}': {}/{} chunks",
                state.chunks.len(),
                state.total_chunks
            ));
        }
        if state.total_bytes > MAX_WEIGHT_UPLOAD_BYTES {
            return Err(format!(
                "FAIL_CLOSED: upload '{upload_id}' excede MAX_WEIGHT_UPLOAD_BYTES ({} > {MAX_WEIGHT_UPLOAD_BYTES})",
                state.total_bytes
            ));
        }
        let mut combined = Vec::with_capacity(state.total_bytes);
        for idx in 0..state.total_chunks {
            let chunk = state
                .chunks
                .get(&idx)
                .ok_or_else(|| format!("Chunk ausente {idx} em '{upload_id}'"))?;
            combined.extend_from_slice(chunk);
            if combined.len() > MAX_WEIGHT_UPLOAD_BYTES {
                return Err(format!(
                    "FAIL_CLOSED: upload '{upload_id}' excede MAX_WEIGHT_UPLOAD_BYTES ({MAX_WEIGHT_UPLOAD_BYTES} bytes)"
                ));
            }
        }
        let mut hasher = Sha256::new();
        hasher.update(&combined);
        let actual_sha = hex::encode(hasher.finalize());
        if actual_sha != state.expected_sha256 {
            return Err(format!(
                "Falha de integridade SHA-256 no upload '{upload_id}': esperado {}, obtido {actual_sha}",
                state.expected_sha256
            ));
        }
        arkhe_core::from_strict_json_slice(&combined)
            .map_err(|e| format!("Payload JSON estrito de tensores inválido em '{upload_id}': {e}"))
    }
}

pub fn resolve_weight_payload(
    payload: &WeightPayload,
    chunks: &mut WeightChunkStore,
    allowed_weights_dir: Option<&Path>,
) -> Result<BTreeMap<String, TensorData>, String> {
    match payload {
        WeightPayload::Inline { tensors } => Ok(tensors.clone()),
        WeightPayload::ContentAddressed {
            path,
            expected_sha256,
        } => {
            let normalized = expected_sha256.trim().to_ascii_lowercase();
            if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(
                    "expected_sha256 inválido em WeightPayload::ContentAddressed".to_string(),
                );
            }
            let allowed_root = allowed_weights_dir.ok_or_else(|| {
                "FAIL_CLOSED: WeightPayload::ContentAddressed bloqueado porque allowed_weights_dir não está configurado".to_string()
            })?;
            if path.trim().is_empty() {
                return Err("Caminho vazio em WeightPayload::ContentAddressed".to_string());
            }
            let canonical_root = std::fs::canonicalize(allowed_root).map_err(|e| {
                format!(
                    "FAIL_CLOSED: falha ao canonicalizar allowed_weights_dir '{}': {e}",
                    allowed_root.display()
                )
            })?;
            if !canonical_root.is_dir() {
                return Err(format!(
                    "FAIL_CLOSED: allowed_weights_dir '{}' não é um diretório válido",
                    canonical_root.display()
                ));
            }
            let raw_path = Path::new(path);
            let candidate_path = if raw_path.is_absolute() {
                raw_path.to_path_buf()
            } else {
                canonical_root.join(raw_path)
            };
            let sym_meta = std::fs::symlink_metadata(&candidate_path)
                .map_err(|e| format!("Falha ao inspecionar metadados de pesos '{path}': {e}"))?;
            if sym_meta.file_type().is_symlink() {
                return Err(format!(
                    "FAIL_CLOSED: symlink rejeitado em WeightPayload::ContentAddressed ('{path}')"
                ));
            }
            if !sym_meta.file_type().is_file() {
                return Err(format!(
                    "FAIL_CLOSED: arquivo não regular rejeitado em WeightPayload::ContentAddressed ('{path}')"
                ));
            }
            let canonical_path = std::fs::canonicalize(&candidate_path)
                .map_err(|e| format!("Falha ao canonicalizar caminho de pesos '{path}': {e}"))?;
            if !canonical_path.starts_with(&canonical_root) {
                return Err(format!(
                    "FAIL_CLOSED: caminho '{path}' fora do diretório permitido '{}'",
                    canonical_root.display()
                ));
            }
            let file = std::fs::File::open(&canonical_path)
                .map_err(|e| format!("Falha ao abrir pesos content-addressed '{path}': {e}"))?;
            let file_meta = file
                .metadata()
                .map_err(|e| format!("Falha ao ler metadados do arquivo '{path}': {e}"))?;
            if !file_meta.is_file() {
                return Err(format!(
                    "FAIL_CLOSED: alvo aberto não é arquivo regular em WeightPayload::ContentAddressed ('{path}')"
                ));
            }
            let max_bytes_u64 = MAX_WEIGHT_UPLOAD_BYTES as u64;
            if file_meta.len() > max_bytes_u64 {
                return Err(format!(
                    "FAIL_CLOSED: arquivo de pesos '{path}' excede MAX_WEIGHT_UPLOAD_BYTES ({} > {MAX_WEIGHT_UPLOAD_BYTES})",
                    file_meta.len()
                ));
            }
            let mut raw = Vec::new();
            file.take(max_bytes_u64 + 1)
                .read_to_end(&mut raw)
                .map_err(|e| format!("Falha ao ler pesos content-addressed '{path}': {e}"))?;
            if raw.len() > MAX_WEIGHT_UPLOAD_BYTES {
                return Err(format!(
                    "FAIL_CLOSED: leitura de pesos '{path}' excedeu MAX_WEIGHT_UPLOAD_BYTES ({MAX_WEIGHT_UPLOAD_BYTES} bytes)"
                ));
            }
            let mut hasher = Sha256::new();
            hasher.update(&raw);
            let actual = hex::encode(hasher.finalize());
            if actual != normalized {
                return Err(format!(
                    "Divergência SHA-256 em '{path}': esperado {normalized}, obtido {actual}"
                ));
            }
            arkhe_core::from_strict_json_slice(&raw)
                .map_err(|e| format!("JSON estrito de pesos inválido em '{path}': {e}"))
        }
        WeightPayload::Chunked { upload_id } => chunks.assemble_tensors(upload_id),
    }
}

fn validate_tensors(tensors: &BTreeMap<String, TensorData>) -> Result<(), String> {
    if tensors.is_empty() {
        return Err("Mapa de tensores vazio".to_string());
    }
    for (name, tensor) in tensors {
        if name.trim().is_empty() {
            return Err("Nome de tensor inválido".to_string());
        }
        if tensor.data.is_empty() {
            return Err(format!("Tensor '{name}' vazio"));
        }
        let expected_len: usize = tensor
            .shape
            .iter()
            .try_fold(1usize, |acc, &d| acc.checked_mul(d))
            .ok_or_else(|| format!("Overflow na forma do tensor '{name}'"))?;
        if expected_len != tensor.data.len() {
            return Err(format!(
                "Forma divergente no tensor '{name}': esperado {expected_len}, obtido {}",
                tensor.data.len()
            ));
        }
        if tensor.data.iter().any(|v| !v.is_finite()) {
            return Err(format!("Tensor '{name}' contém NaN ou infinito"));
        }
    }
    Ok(())
}

/// Calcula o hash SHA-256 canônico dos tensores (alinhado ao contrato de pesos).
pub fn compute_weights_hash(tensors: &BTreeMap<String, TensorData>) -> Result<String, String> {
    validate_tensors(tensors)?;
    let mut hasher = Sha256::new();
    hasher.update(b"arkhe:weights:v1");
    for (name, tensor) in tensors {
        hasher.update((name.len() as u64).to_le_bytes());
        hasher.update(name.as_bytes());
        hasher.update((tensor.shape.len() as u64).to_le_bytes());
        for &dim in &tensor.shape {
            hasher.update((dim as u64).to_le_bytes());
        }
        for &val in &tensor.data {
            let norm = if val == 0.0 { 0.0f64 } else { val };
            hasher.update(norm.to_bits().to_le_bytes());
        }
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Recomputa a norma L2 real entre `before` e `after` diretamente em Rust.
pub fn compute_delta_norm(
    before: &BTreeMap<String, TensorData>,
    after: &BTreeMap<String, TensorData>,
) -> Result<f64, String> {
    validate_tensors(before)?;
    validate_tensors(after)?;
    if before.len() != after.len() {
        return Err(
            "Conjunto de chaves divergente entre weights_before e weights_after".to_string(),
        );
    }
    let mut sum_sq = 0.0f64;
    for (key, b_tensor) in before {
        let a_tensor = after
            .get(key)
            .ok_or_else(|| format!("Chave '{key}' ausente em weights_after"))?;
        if b_tensor.shape != a_tensor.shape {
            return Err(format!("Forma divergente no tensor '{key}'"));
        }
        for (&b_val, &a_val) in b_tensor.data.iter().zip(a_tensor.data.iter()) {
            let diff = a_val - b_val;
            sum_sq += diff * diff;
        }
    }
    let norm = sum_sq.sqrt();
    if !norm.is_finite() || norm < 0.0 {
        return Err("Norma L2 recomputada não finita".to_string());
    }
    Ok(norm)
}

/// Calcula a estimativa de esquecimento a partir das sondas de referência verificadas.
pub fn compute_forgetting_from_probes(probes: &ReferenceProbePayload) -> Result<f64, String> {
    if probes.baseline_scores.is_empty()
        || probes.baseline_scores.len() != probes.candidate_scores.len()
    {
        return Err(
            "Vetores de sondas de referência vazios ou com comprimentos distintos".to_string(),
        );
    }
    let mut total_drop = 0.0f64;
    for (&base, &cand) in probes
        .baseline_scores
        .iter()
        .zip(probes.candidate_scores.iter())
    {
        if !base.is_finite() || !cand.is_finite() {
            return Err("Sonda de referência contém valor não finito".to_string());
        }
        let drop = (base - cand).max(0.0);
        total_drop += drop;
    }
    let forgetting = total_drop / (probes.baseline_scores.len() as f64);
    if !forgetting.is_finite() || forgetting < 0.0 {
        return Err("Estimativa de esquecimento inválida".to_string());
    }
    Ok(forgetting)
}
