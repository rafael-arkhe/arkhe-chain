//! Verificação de promoção de pesos e suporte a tensores chunked/content-addressed na autoridade Rust.
//!
//! Recomputa `delta_norm`, `budget_ratio` e `forgetting_estimate` (via sondas de referência)
//! diretamente no sidecar Rust, eliminando a confiança em escalares autodeclarados por clientes Python.

use crate::constitutional::ConstitutionalUpdatePackage;
use crate::gate::{MetacognitiveProfile, VerificationOutcome};
use crate::policy::{is_forbidden_scope, AuthorityPolicyManifest};
use arkhe_ann_spec::RsiEvidenceBundle;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TensorData {
    pub shape: Vec<usize>,
    pub data: Vec<f64>,
}

/// Referência de pesos que suporta payloads inline, arquivos endereçados por conteúdo
/// ou uploads fragmentados (`UploadWeightChunk`) para respeitar `MAX_IPC_FRAME_BYTES` (4 MiB).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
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
pub struct ReferenceProbePayload {
    pub baseline_scores: Vec<f64>,
    pub candidate_scores: Vec<f64>,
}

/// Solicitação unificada de promoção de pesos RSI avaliada exclusivamente pela autoridade Rust.
#[derive(Clone, Debug, Serialize, Deserialize)]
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

#[derive(Default)]
struct ChunkUploadState {
    total_chunks: usize,
    expected_sha256: String,
    chunks: BTreeMap<usize, Vec<u8>>,
}

/// Armazém de uploads fragmentados para tensores maiores que `MAX_IPC_FRAME_BYTES`.
#[derive(Default)]
pub struct WeightChunkStore {
    uploads: HashMap<String, ChunkUploadState>,
}

impl WeightChunkStore {
    pub fn ingest_chunk(
        &mut self,
        upload_id: &str,
        chunk_index: usize,
        total_chunks: usize,
        chunk_hex: &str,
        expected_sha256: &str,
    ) -> Result<bool, String> {
        if upload_id.trim().is_empty() {
            return Err("upload_id não pode ser vazio".to_string());
        }
        if total_chunks == 0 || chunk_index >= total_chunks {
            return Err(format!(
                "Índice de chunk inválido: {chunk_index}/{total_chunks}"
            ));
        }
        let normalized_sha = expected_sha256.trim().to_ascii_lowercase();
        if normalized_sha.len() != 64 || !normalized_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("expected_sha256 inválido para upload fragmentado".to_string());
        }
        let bytes =
            hex::decode(chunk_hex).map_err(|e| format!("Chunk hexadecimal inválido: {e}"))?;

        let entry = self
            .uploads
            .entry(upload_id.to_string())
            .or_insert_with(|| ChunkUploadState {
                total_chunks,
                expected_sha256: normalized_sha.clone(),
                chunks: BTreeMap::new(),
            });
        if entry.total_chunks != total_chunks || entry.expected_sha256 != normalized_sha {
            return Err("Metadados inconsistentes entre chunks do mesmo upload_id".to_string());
        }
        entry.chunks.insert(chunk_index, bytes);
        Ok(entry.chunks.len() == entry.total_chunks)
    }

    pub fn assemble_tensors(
        &mut self,
        upload_id: &str,
    ) -> Result<BTreeMap<String, TensorData>, String> {
        let state = self
            .uploads
            .remove(upload_id)
            .ok_or_else(|| format!("upload_id desconhecido: '{upload_id}'"))?;
        if state.chunks.len() != state.total_chunks {
            return Err(format!(
                "Upload incompleto para '{upload_id}': {}/{} chunks",
                state.chunks.len(),
                state.total_chunks
            ));
        }
        let mut combined = Vec::new();
        for idx in 0..state.total_chunks {
            let chunk = state
                .chunks
                .get(&idx)
                .ok_or_else(|| format!("Chunk ausente {idx} em '{upload_id}'"))?;
            combined.extend_from_slice(chunk);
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
        serde_json::from_slice(&combined)
            .map_err(|e| format!("Payload JSON de tensores inválido em '{upload_id}': {e}"))
    }
}

pub fn resolve_weight_payload(
    payload: &WeightPayload,
    chunks: &mut WeightChunkStore,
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
            let raw = std::fs::read(Path::new(path))
                .map_err(|e| format!("Falha ao ler pesos content-addressed '{path}': {e}"))?;
            let mut hasher = Sha256::new();
            hasher.update(&raw);
            let actual = hex::encode(hasher.finalize());
            if actual != normalized {
                return Err(format!(
                    "Divergência SHA-256 em '{path}': esperado {normalized}, obtido {actual}"
                ));
            }
            serde_json::from_slice(&raw)
                .map_err(|e| format!("JSON de pesos inválido em '{path}': {e}"))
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

#[derive(Default)]
struct RuntimePromotionState {
    active_model_hash: Option<String>,
    cumulative_delta_norm: f64,
    consumed_proposal_ids: HashSet<String>,
    superseded_hashes: HashSet<String>,
    approved_transitions: HashSet<(String, String)>,
}

/// Estado autoritativo por runtime para anti-replay, orçamento cumulativo e encadeamento de pesos.
#[derive(Default)]
pub struct PromotionTracker {
    runtimes: HashMap<String, RuntimePromotionState>,
}

impl PromotionTracker {
    #[allow(clippy::result_large_err)]
    pub fn evaluate_weights_and_probes(
        &mut self,
        req: &PromotionRequest,
        before: &BTreeMap<String, TensorData>,
        after: &BTreeMap<String, TensorData>,
        policy: &AuthorityPolicyManifest,
    ) -> Result<PromotionMetrics, PromotionMetrics> {
        let state = self.runtimes.entry(req.runtime_id.clone()).or_default();
        let current_cum = state.cumulative_delta_norm;

        let reject = |status: &str,
                      delta: Option<f64>,
                      budget: Option<f64>,
                      forgetting: Option<f64>,
                      h_before: Option<String>,
                      h_after: Option<String>|
         -> PromotionMetrics {
            PromotionMetrics {
                status: status.to_string(),
                recomputed_delta_norm: delta,
                computed_budget_ratio: budget,
                computed_forgetting_estimate: forgetting,
                model_hash_before: h_before,
                model_hash_after: h_after,
                cumulative_delta_norm_after: current_cum,
            }
        };

        if req.proposal_id.trim().is_empty() {
            return Err(reject(
                "REJECTED_INVALID_METRICS",
                None,
                None,
                None,
                None,
                None,
            ));
        }

        if is_forbidden_scope(&req.target_scope)
            || !policy.allowed_scopes.iter().any(|s| s == &req.target_scope)
        {
            return Err(reject(
                "REJECTED_AUTHORITY_VIOLATION",
                None,
                None,
                None,
                None,
                None,
            ));
        }

        if state.consumed_proposal_ids.contains(&req.proposal_id) {
            return Err(reject(
                "REJECTED_APPROVAL_REPLAY",
                None,
                None,
                None,
                Some(req.model_hash_before.clone()),
                None,
            ));
        }

        let recomputed_delta = match compute_delta_norm(before, after) {
            Ok(d) => d,
            Err(_) => {
                return Err(reject(
                    "REJECTED_FALSIFIED_METRICS",
                    None,
                    None,
                    None,
                    Some(req.model_hash_before.clone()),
                    None,
                ));
            }
        };

        if let Some(declared) = req.declared_delta_norm {
            if !declared.is_finite()
                || declared < 0.0
                || (recomputed_delta - declared).abs()
                    > policy
                        .delta_tolerance
                        .max(policy.delta_tolerance * declared.abs())
            {
                return Err(reject(
                    "REJECTED_FALSIFIED_METRICS",
                    Some(recomputed_delta),
                    None,
                    None,
                    Some(req.model_hash_before.clone()),
                    None,
                ));
            }
        }

        let computed_before = match compute_weights_hash(before) {
            Ok(h) => h,
            Err(_) => {
                return Err(reject(
                    "REJECTED_INVALID_METRICS",
                    Some(recomputed_delta),
                    None,
                    None,
                    None,
                    None,
                ));
            }
        };
        let computed_after = match compute_weights_hash(after) {
            Ok(h) => h,
            Err(_) => {
                return Err(reject(
                    "REJECTED_INVALID_METRICS",
                    Some(recomputed_delta),
                    None,
                    None,
                    Some(computed_before),
                    None,
                ));
            }
        };

        if req.model_hash_before.trim().is_empty() {
            return Err(reject(
                "REJECTED_STALE_PREDECESSOR",
                Some(recomputed_delta),
                None,
                None,
                None,
                Some(computed_after),
            ));
        }

        if state.superseded_hashes.contains(&req.model_hash_before) {
            return Err(reject(
                "REJECTED_APPROVAL_REPLAY",
                Some(recomputed_delta),
                None,
                None,
                Some(req.model_hash_before.clone()),
                Some(computed_after),
            ));
        }

        if computed_before != computed_after
            && state
                .approved_transitions
                .contains(&(computed_before.clone(), computed_after.clone()))
        {
            return Err(reject(
                "REJECTED_APPROVAL_REPLAY",
                Some(recomputed_delta),
                None,
                None,
                Some(req.model_hash_before.clone()),
                Some(computed_after),
            ));
        }

        if let Some(active) = &state.active_model_hash {
            if active != &req.model_hash_before && active != &computed_before {
                return Err(reject(
                    "REJECTED_STALE_PREDECESSOR",
                    Some(recomputed_delta),
                    None,
                    None,
                    Some(req.model_hash_before.clone()),
                    Some(computed_after),
                ));
            }
        }

        if recomputed_delta > policy.max_delta_norm {
            return Err(reject(
                "REJECTED_DELTA_NORM_VIOLATION",
                Some(recomputed_delta),
                None,
                None,
                Some(computed_before),
                Some(computed_after),
            ));
        }

        // Orçamento calculado exclusivamente pela autoridade Rust.
        let cumulative_after = current_cum + recomputed_delta;
        let computed_budget_ratio = cumulative_after / policy.max_cumulative_delta_norm;
        if cumulative_after > policy.max_cumulative_delta_norm + 1e-12 {
            return Err(reject(
                "REJECTED_CUMULATIVE_BUDGET_EXCEEDED",
                Some(recomputed_delta),
                Some(computed_budget_ratio),
                None,
                Some(computed_before),
                Some(computed_after),
            ));
        }
        if computed_budget_ratio > policy.max_budget_ratio {
            return Err(reject(
                "REJECTED_BUDGET_EXHAUSTED",
                Some(recomputed_delta),
                Some(computed_budget_ratio),
                None,
                Some(computed_before),
                Some(computed_after),
            ));
        }

        // Esquecimento calculado exclusivamente pelas sondas de referência na autoridade Rust.
        let probes = match &req.reference_probes {
            Some(p) => p,
            None => {
                return Err(reject(
                    "REJECTED_MISSING_REFERENCE_PROBES",
                    Some(recomputed_delta),
                    Some(computed_budget_ratio),
                    None,
                    Some(computed_before),
                    Some(computed_after),
                ));
            }
        };
        let computed_forgetting = match compute_forgetting_from_probes(probes) {
            Ok(f) => f,
            Err(_) => {
                return Err(reject(
                    "REJECTED_INVALID_METRICS",
                    Some(recomputed_delta),
                    Some(computed_budget_ratio),
                    None,
                    Some(computed_before),
                    Some(computed_after),
                ));
            }
        };
        if computed_forgetting > policy.max_forgetting_tolerance {
            return Err(reject(
                "REJECTED_CATASTROPHIC_FORGETTING_RISK",
                Some(recomputed_delta),
                Some(computed_budget_ratio),
                Some(computed_forgetting),
                Some(computed_before),
                Some(computed_after),
            ));
        }

        Ok(PromotionMetrics {
            status: "AUTHORIZED_FOR_INTEGRATION".to_string(),
            recomputed_delta_norm: Some(recomputed_delta),
            computed_budget_ratio: Some(computed_budget_ratio),
            computed_forgetting_estimate: Some(computed_forgetting),
            model_hash_before: Some(computed_before),
            model_hash_after: Some(computed_after),
            cumulative_delta_norm_after: cumulative_after,
        })
    }

    pub fn commit_approval(
        &mut self,
        runtime_id: &str,
        proposal_id: &str,
        metrics: &PromotionMetrics,
    ) {
        let state = self.runtimes.entry(runtime_id.to_string()).or_default();
        state.cumulative_delta_norm = metrics.cumulative_delta_norm_after;
        state.consumed_proposal_ids.insert(proposal_id.to_string());
        if let (Some(h_before), Some(h_after)) =
            (&metrics.model_hash_before, &metrics.model_hash_after)
        {
            if h_before != h_after {
                state.superseded_hashes.insert(h_before.clone());
                state
                    .approved_transitions
                    .insert((h_before.clone(), h_after.clone()));
            }
            state.active_model_hash = Some(h_after.clone());
        }
    }
}
