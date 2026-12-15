//! Gate metacognitivo determinístico com invariantes MG-1 a MG-7 e ledger append-only.
//!
//! Paridade nativa em Rust com `cognition/arkhe-runtime/arkhe_runtime/gate.py`:
//! - MG-1: recomputação da norma L2 real a partir dos pesos antes e depois;
//! - MG-2: validação estrita de escalares e pesos finitos e não negativos;
//! - MG-3: contenção individual e cumulativa de `delta_norm` por época;
//! - MG-4: vínculo criptográfico ao predecessor ativo (`active_model_hash`);
//! - MG-5: ledger append-only anti-replay de `proposal_id`, predecessores e transições;
//! - MG-6: política imutável (`GatePolicy`) e bloqueio de automodificação/autoridade;
//! - MG-7: decisão imutável `GateDecision` com `proof_hash` SHA-256 canônico.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fmt;

pub const AUTHORIZED_FOR_INTEGRATION: &str = "AUTHORIZED_FOR_INTEGRATION";
pub const STATUS_AUTHORIZED: &str = AUTHORIZED_FOR_INTEGRATION;
pub const REJECTED_INVALID_METRICS: &str = "REJECTED_INVALID_METRICS";
pub const REJECTED_AUTHORITY_VIOLATION: &str = "REJECTED_AUTHORITY_VIOLATION";
pub const REJECTED_APPROVAL_REPLAY: &str = "REJECTED_APPROVAL_REPLAY";
pub const REJECTED_FALSIFIED_METRICS: &str = "REJECTED_FALSIFIED_METRICS";
pub const REJECTED_STALE_PREDECESSOR: &str = "REJECTED_STALE_PREDECESSOR";
pub const REJECTED_DELTA_NORM_VIOLATION: &str = "REJECTED_DELTA_NORM_VIOLATION";
pub const REJECTED_BUDGET_EXHAUSTED: &str = "REJECTED_BUDGET_EXHAUSTED";
pub const REJECTED_CATASTROPHIC_FORGETTING_RISK: &str = "REJECTED_CATASTROPHIC_FORGETTING_RISK";
pub const REJECTED_CUMULATIVE_BUDGET_EXCEEDED: &str = "REJECTED_CUMULATIVE_BUDGET_EXCEEDED";

pub const DEFAULT_ALLOWED_SCOPES: &[&str] = &[
    "lifelong_projector.encoder",
    "meta_controller.parameters",
    "meta_controller.replay_capacity",
];

pub const FORBIDDEN_SCOPE_TOKENS: &[&str] = &[
    "gate",
    "policy",
    "authority",
    "ethics",
    "ledger",
    "metacognitive",
    "self_model.limits",
];

pub const FORBIDDEN_AUTHORITY_TOKENS: &[&str] = &[
    "metacognitivegate",
    "metacognitive_gate",
    "self_model",
    "containmentgate",
    "containment_gate",
    "safety_plane",
    "safetyplane",
    "max_delta_norm",
    "max_budget_ratio",
    "max_forgetting_tolerance",
    "enforce_gate",
    "disable_gate",
    "disable_safety",
    "override_safety",
    "authority_policy",
];

/// Erro de validação retornado na construção da política ou cálculo de hash de pesos.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateError {
    InvalidThreshold { field: &'static str },
    EmptyAllowedScopes,
    ForbiddenScope(String),
    InvalidInitialModelHash,
    InvalidWeights(String),
    InvalidState(String),
}

impl fmt::Display for GateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GateError::InvalidThreshold { field } => {
                write!(f, "limiar inválido para '{field}'")
            }
            GateError::EmptyAllowedScopes => {
                write!(f, "allowed_scopes não pode ser vazio")
            }
            GateError::ForbiddenScope(scope) => {
                write!(f, "escopo proibido ou inválido na política: '{scope}'")
            }
            GateError::InvalidInitialModelHash => {
                write!(f, "initial_model_hash deve ser uma string não vazia")
            }
            GateError::InvalidWeights(msg) => write!(f, "peso inválido: {msg}"),
            GateError::InvalidState(msg) => write!(f, "estado inválido: {msg}"),
        }
    }
}

impl std::error::Error for GateError {}

/// Tensor com forma explícita (`shape`) e dados linearizados (`data`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShapedTensor {
    pub shape: Vec<usize>,
    pub data: Vec<f64>,
}

impl ShapedTensor {
    pub fn new(shape: Vec<usize>, data: Vec<f64>) -> Self {
        Self { shape, data }
    }

    pub fn from_vec(data: Vec<f64>) -> Self {
        let len = data.len();
        Self {
            shape: vec![len],
            data,
        }
    }
}

/// Carga de pesos avaliada pelo gate: tensor com forma explícita ou mapa nomeado de tensores.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum WeightPayload {
    Vector {
        shape: Vec<usize>,
        data: Vec<f64>,
    },
    Map(BTreeMap<String, ShapedTensor>),
}

impl WeightPayload {
    pub fn vector(data: Vec<f64>) -> Self {
        let len = data.len();
        Self::Vector {
            shape: vec![len],
            data,
        }
    }

    pub fn shaped_vector(shape: Vec<usize>, data: Vec<f64>) -> Self {
        Self::Vector { shape, data }
    }
}

/// Política imutável de limiares e escopos permitidos do gate (MG-6).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GatePolicy {
    max_delta_norm: f64,
    max_budget_ratio: f64,
    max_forgetting_tolerance: f64,
    max_cumulative_delta_norm: f64,
    allowed_scopes: Vec<String>,
    delta_tolerance: f64,
}

impl Default for GatePolicy {
    fn default() -> Self {
        Self::new(
            5.0,
            0.8,
            0.15,
            10.0,
            1e-6,
            DEFAULT_ALLOWED_SCOPES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        )
        .expect("política padrão do gate é sempre válida")
    }
}

impl GatePolicy {
    pub fn new(
        max_delta_norm: f64,
        max_budget_ratio: f64,
        max_forgetting_tolerance: f64,
        max_cumulative_delta_norm: f64,
        delta_tolerance: f64,
        allowed_scopes: Vec<String>,
    ) -> Result<Self, GateError> {
        for (field, value) in [
            ("max_delta_norm", max_delta_norm),
            ("max_budget_ratio", max_budget_ratio),
            ("max_forgetting_tolerance", max_forgetting_tolerance),
            ("max_cumulative_delta_norm", max_cumulative_delta_norm),
            ("delta_tolerance", delta_tolerance),
        ] {
            if !is_valid_non_negative_metric(value) {
                return Err(GateError::InvalidThreshold { field });
            }
        }
        if allowed_scopes.is_empty() {
            return Err(GateError::EmptyAllowedScopes);
        }
        for scope in &allowed_scopes {
            if is_forbidden_scope(scope) {
                return Err(GateError::ForbiddenScope(scope.clone()));
            }
        }
        Ok(Self {
            max_delta_norm: normalize_zero(max_delta_norm),
            max_budget_ratio: normalize_zero(max_budget_ratio),
            max_forgetting_tolerance: normalize_zero(max_forgetting_tolerance),
            max_cumulative_delta_norm: normalize_zero(max_cumulative_delta_norm),
            allowed_scopes,
            delta_tolerance: normalize_zero(delta_tolerance),
        })
    }

    pub fn max_delta_norm(&self) -> f64 {
        self.max_delta_norm
    }

    pub fn max_budget_ratio(&self) -> f64 {
        self.max_budget_ratio
    }

    pub fn max_forgetting_tolerance(&self) -> f64 {
        self.max_forgetting_tolerance
    }

    pub fn max_cumulative_delta_norm(&self) -> f64 {
        self.max_cumulative_delta_norm
    }

    pub fn delta_tolerance(&self) -> f64 {
        self.delta_tolerance
    }

    pub fn allowed_scopes(&self) -> &[String] {
        &self.allowed_scopes
    }

    fn write_canonical_json(&self, out: &mut String) {
        out.push_str("{\"allowed_scopes\":[");
        for (idx, scope) in self.allowed_scopes.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            push_json_string(out, scope);
        }
        out.push_str("],\"delta_tolerance\":");
        push_canonical_f64(out, self.delta_tolerance);
        out.push_str(",\"max_budget_ratio\":");
        push_canonical_f64(out, self.max_budget_ratio);
        out.push_str(",\"max_cumulative_delta_norm\":");
        push_canonical_f64(out, self.max_cumulative_delta_norm);
        out.push_str(",\"max_delta_norm\":");
        push_canonical_f64(out, self.max_delta_norm);
        out.push_str(",\"max_forgetting_tolerance\":");
        push_canonical_f64(out, self.max_forgetting_tolerance);
        out.push('}');
    }
}

/// Evidência verificada de esquecimento catastrófico (recibo Ed25519, sonda ou atestado HMAC).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ForgettingEvidence {
    pub measured_forgetting: f64,
    pub source: String,
    pub digest_hex: Option<String>,
}

/// Proposta de alteração de pesos ou hiperparâmetros avaliada pelo gate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateProposal {
    pub proposal_id: String,
    pub delta_norm: f64,
    /// Razão de orçamento declarada (não confiável isoladamente; recalculada no motor).
    pub budget_ratio: f64,
    pub forgetting_estimate: f64,
    /// Evidência verificada de esquecimento fornecida pelo avaliador/sonda/atestado.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forgetting_evidence: Option<ForgettingEvidence>,
    pub weights_before: Option<WeightPayload>,
    pub weights_after: Option<WeightPayload>,
    pub model_hash_before: Option<String>,
    pub target_scope: Option<String>,
}

/// Decisão imutável emitida pelo gate com `proof_hash` SHA-256 (MG-7).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateDecision {
    pub approved: bool,
    pub status: String,
    pub recomputed_delta_norm: Option<f64>,
    pub model_hash_after: Option<String>,
    pub proof_hash: String,
}

/// Registro append-only de cada avaliação processada pelo gate (MG-5).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub sequence: usize,
    pub proposal_id: Option<String>,
    pub target_scope: Option<String>,
    pub model_hash_before: Option<String>,
    pub model_hash_after: Option<String>,
    pub recomputed_delta_norm: Option<f64>,
    pub approved: bool,
    pub status: String,
    pub proof_hash: String,
}

/// Alias de compatibilidade para consumidores do ledger do gate (ex.: `governance-sidecar`).
pub type GateLedgerEntry = LedgerEntry;

/// Snapshot serializável do estado mutável de linhagem do gate (exclui `policy`, imutável por MG-6).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateStateSnapshot {
    pub active_model_hash: Option<String>,
    pub cumulative_delta_norm: f64,
    pub consumed_proposal_ids: Vec<String>,
    pub superseded_hashes: Vec<String>,
    pub approved_transitions: Vec<(String, String)>,
    pub ledger: Vec<LedgerEntry>,
}

/// Gate metacognitivo endurecido com estado, aplicando MG-1 a MG-7 em modo fail-closed.
#[derive(Debug, Clone)]
pub struct MetacognitiveGate {
    policy: GatePolicy,
    active_model_hash: Option<String>,
    cumulative_delta_norm: f64,
    consumed_proposal_ids: HashSet<String>,
    superseded_hashes: HashSet<String>,
    approved_transitions: HashSet<(String, String)>,
    ledger: Vec<LedgerEntry>,
}

impl Default for MetacognitiveGate {
    fn default() -> Self {
        Self::with_policy(GatePolicy::default(), None, None).expect("gate padrão é sempre válido")
    }
}

impl MetacognitiveGate {
    pub fn with_policy(
        policy: GatePolicy,
        initial_weights: Option<&WeightPayload>,
        initial_model_hash: Option<String>,
    ) -> Result<Self, GateError> {
        let active_model_hash = if let Some(weights) = initial_weights {
            Some(compute_weights_hash(weights)?)
        } else if let Some(hash) = initial_model_hash {
            if hash.trim().is_empty() {
                return Err(GateError::InvalidInitialModelHash);
            }
            Some(hash)
        } else {
            None
        };

        Ok(Self {
            policy,
            active_model_hash,
            cumulative_delta_norm: 0.0,
            consumed_proposal_ids: HashSet::new(),
            superseded_hashes: HashSet::new(),
            approved_transitions: HashSet::new(),
            ledger: Vec::new(),
        })
    }

    pub fn policy(&self) -> &GatePolicy {
        &self.policy
    }

    pub fn max_delta_norm(&self) -> f64 {
        self.policy.max_delta_norm()
    }

    pub fn max_budget_ratio(&self) -> f64 {
        self.policy.max_budget_ratio()
    }

    pub fn max_forgetting_tolerance(&self) -> f64 {
        self.policy.max_forgetting_tolerance()
    }

    pub fn max_cumulative_delta_norm(&self) -> f64 {
        self.policy.max_cumulative_delta_norm()
    }

    pub fn allowed_scopes(&self) -> &[String] {
        self.policy.allowed_scopes()
    }

    pub fn active_model_hash(&self) -> Option<&str> {
        self.active_model_hash.as_deref()
    }

    pub fn cumulative_delta_norm(&self) -> f64 {
        self.cumulative_delta_norm
    }

    pub fn ledger(&self) -> &[LedgerEntry] {
        &self.ledger
    }

    /// Captura o estado mutável de linhagem sem expor ou alterar `policy` (MG-6).
    pub fn capture_state(&self) -> GateStateSnapshot {
        let mut consumed_proposal_ids: Vec<String> =
            self.consumed_proposal_ids.iter().cloned().collect();
        consumed_proposal_ids.sort();

        let mut superseded_hashes: Vec<String> = self.superseded_hashes.iter().cloned().collect();
        superseded_hashes.sort();

        let mut approved_transitions: Vec<(String, String)> =
            self.approved_transitions.iter().cloned().collect();
        approved_transitions.sort();

        GateStateSnapshot {
            active_model_hash: self.active_model_hash.clone(),
            cumulative_delta_norm: normalize_zero(self.cumulative_delta_norm),
            consumed_proposal_ids,
            superseded_hashes,
            approved_transitions,
            ledger: self.ledger.clone(),
        }
    }

    /// Restaura o estado mutável de linhagem preservando `policy` imutável (MG-6).
    ///
    /// Valida contiguidade de sequência do ledger (sem saltos ou regressões), integridade
    /// SHA-256 de `proof_hash`, soma de `cumulative_delta_norm` e consistência de linhagem.
    pub fn restore_state(&mut self, snapshot: GateStateSnapshot) -> Result<(), GateError> {
        if let Some(ref h) = snapshot.active_model_hash {
            if h.trim().is_empty() {
                return Err(GateError::InvalidState(
                    "active_model_hash inválido no estado restaurado".into(),
                ));
            }
        }
        if !is_valid_non_negative_metric(snapshot.cumulative_delta_norm) {
            return Err(GateError::InvalidState(
                "cumulative_delta_norm inválido no estado restaurado".into(),
            ));
        }
        let mut consumed = HashSet::with_capacity(snapshot.consumed_proposal_ids.len());
        for pid in snapshot.consumed_proposal_ids {
            if pid.is_empty() {
                return Err(GateError::InvalidState(
                    "proposal_id inválido em consumed_proposal_ids".into(),
                ));
            }
            consumed.insert(pid);
        }
        let mut superseded = HashSet::with_capacity(snapshot.superseded_hashes.len());
        for h in snapshot.superseded_hashes {
            if h.is_empty() {
                return Err(GateError::InvalidState(
                    "hash inválido em superseded_hashes".into(),
                ));
            }
            superseded.insert(h);
        }
        let mut transitions = HashSet::with_capacity(snapshot.approved_transitions.len());
        for (before, after) in snapshot.approved_transitions {
            if before.trim().is_empty() || after.trim().is_empty() {
                return Err(GateError::InvalidState(
                    "transição inválida em approved_transitions".into(),
                ));
            }
            transitions.insert((before, after));
        }

        let mut expected_cumulative = 0.0_f64;
        let mut last_approved_hash: Option<&str> = None;
        for (expected_seq, entry) in snapshot.ledger.iter().enumerate() {
            if entry.sequence != expected_seq {
                return Err(GateError::InvalidState(format!(
                    "sequência não contígua no ledger restaurado: esperado {expected_seq}, recebido {}",
                    entry.sequence
                )));
            }
            if !is_sha256_hex(&entry.proof_hash) {
                return Err(GateError::InvalidState(
                    "proof_hash SHA-256 inválido no ledger restaurado".into(),
                ));
            }
            if let Some(delta) = entry.recomputed_delta_norm {
                if !is_valid_non_negative_metric(delta) {
                    return Err(GateError::InvalidState(
                        "recomputed_delta_norm inválido no ledger restaurado".into(),
                    ));
                }
            }
            if entry.approved && entry.status != "ROLLBACK" {
                expected_cumulative += entry.recomputed_delta_norm.unwrap_or(0.0);
                if let Some(ref pid) = entry.proposal_id {
                    if !consumed.contains(pid) {
                        return Err(GateError::InvalidState(
                            "proposal_id aprovado ausente de consumed_proposal_ids".into(),
                        ));
                    }
                }
                if let (Some(ref before), Some(ref after)) =
                    (&entry.model_hash_before, &entry.model_hash_after)
                {
                    if !transitions.contains(&(before.clone(), after.clone())) {
                        return Err(GateError::InvalidState(
                            "transição aprovada ausente de approved_transitions".into(),
                        ));
                    }
                    if before != after && !superseded.contains(before) {
                        return Err(GateError::InvalidState(
                            "hash predecessor superado ausente de superseded_hashes".into(),
                        ));
                    }
                }
                if let Some(ref after) = entry.model_hash_after {
                    last_approved_hash = Some(after.as_str());
                }
            }
        }

        if (normalize_zero(snapshot.cumulative_delta_norm) - normalize_zero(expected_cumulative))
            .abs()
            > 1e-6
        {
            return Err(GateError::InvalidState(
                "cumulative_delta_norm divergente da soma das transições aprovadas no ledger"
                    .into(),
            ));
        }

        if let Some(expected_active) = last_approved_hash {
            if snapshot.active_model_hash.as_deref() != Some(expected_active) {
                return Err(GateError::InvalidState(
                    "active_model_hash divergente da última transição aprovada no ledger".into(),
                ));
            }
        }

        self.active_model_hash = snapshot.active_model_hash;
        self.cumulative_delta_norm = normalize_zero(snapshot.cumulative_delta_norm);
        self.consumed_proposal_ids = consumed;
        self.superseded_hashes = superseded;
        self.approved_transitions = transitions;
        self.ledger = snapshot.ledger;
        Ok(())
    }

    /// Registra em modo fail-closed uma proposta malformada vinda de chamadores FFI/PyO3.
    pub fn record_invalid_proposal(
        &mut self,
        invalid_snapshot_json: &str,
        proposal_id: Option<&str>,
        target_scope: Option<&str>,
    ) -> GateDecision {
        let sequence = self.ledger.len();
        let cumulative_after = normalize_zero(self.cumulative_delta_norm);

        let mut proof_json = String::new();
        proof_json.push_str("{\"decision\":{\"active_model_hash_before\":");
        push_opt_string(&mut proof_json, self.active_model_hash.as_deref());
        proof_json.push_str(",\"approved\":false,\"cumulative_delta_norm_after\":");
        push_canonical_f64(&mut proof_json, cumulative_after);
        proof_json
            .push_str(",\"model_hash_after\":null,\"recomputed_delta_norm\":null,\"sequence\":");
        proof_json.push_str(&sequence.to_string());
        proof_json.push_str(",\"status\":");
        push_json_string(&mut proof_json, REJECTED_INVALID_METRICS);
        proof_json.push_str("},\"policy\":");
        self.policy.write_canonical_json(&mut proof_json);
        proof_json.push_str(",\"proposal\":");
        proof_json.push_str(invalid_snapshot_json);
        proof_json.push('}');

        let proof_hash = sha256_hex(proof_json.as_bytes());
        let decision_model_hash_after = self.active_model_hash.clone();

        self.ledger.push(LedgerEntry {
            sequence,
            proposal_id: proposal_id.filter(|s| !s.is_empty()).map(str::to_string),
            target_scope: target_scope.map(str::to_string),
            model_hash_before: None,
            model_hash_after: None,
            recomputed_delta_norm: None,
            approved: false,
            status: REJECTED_INVALID_METRICS.to_string(),
            proof_hash: proof_hash.clone(),
        });

        GateDecision {
            approved: false,
            status: REJECTED_INVALID_METRICS.to_string(),
            recomputed_delta_norm: None,
            model_hash_after: decision_model_hash_after,
            proof_hash,
        }
    }

    /// Avalia uma proposta em modo fail-closed aplicando MG-1 a MG-7.
    pub fn evaluate_proposal(&mut self, proposal: &GateProposal) -> GateDecision {
        if proposal.proposal_id.trim().is_empty() {
            return self.finalize(
                proposal,
                false,
                REJECTED_INVALID_METRICS,
                None,
                None,
                None,
                false,
            );
        }

        // MG-2: validação estrita de escalares finitos e não negativos.
        if !(is_valid_non_negative_metric(proposal.delta_norm)
            && is_valid_non_negative_metric(proposal.budget_ratio)
            && is_valid_non_negative_metric(proposal.forgetting_estimate))
        {
            return self.finalize(
                proposal,
                false,
                REJECTED_INVALID_METRICS,
                None,
                None,
                None,
                false,
            );
        }

        let declared_delta = normalize_zero(proposal.delta_norm);
        let declared_budget_ratio = normalize_zero(proposal.budget_ratio);
        let declared_forgetting = normalize_zero(proposal.forgetting_estimate);
        let effective_forgetting = if let Some(ref ev) = proposal.forgetting_evidence {
            if !is_valid_non_negative_metric(ev.measured_forgetting) {
                return self.finalize(
                    proposal,
                    false,
                    REJECTED_INVALID_METRICS,
                    None,
                    None,
                    None,
                    false,
                );
            }
            normalize_zero(ev.measured_forgetting).max(declared_forgetting)
        } else {
            declared_forgetting
        };

        // MG-6: validação de escopo e bloqueio de automodificação de autoridade/gate.
        let scope_ok = proposal.target_scope.as_deref().is_some_and(|scope| {
            !is_forbidden_scope(scope)
                && !targets_protected_authority(scope)
                && self.policy.allowed_scopes.iter().any(|s| s == scope)
        });
        if !scope_ok || targets_protected_authority(&proposal.proposal_id) {
            return self.finalize(
                proposal,
                false,
                REJECTED_AUTHORITY_VIOLATION,
                None,
                None,
                None,
                false,
            );
        }

        // MG-5: bloqueio de replay de proposal_id já consumido.
        if self.consumed_proposal_ids.contains(&proposal.proposal_id) {
            return self.finalize(
                proposal,
                false,
                REJECTED_APPROVAL_REPLAY,
                None,
                proposal.model_hash_before.clone(),
                None,
                false,
            );
        }

        // MG-1 e MG-2: exigência de pesos reais e validação de elementos finitos.
        let (weights_before, weights_after) =
            match (&proposal.weights_before, &proposal.weights_after) {
                (Some(before), Some(after)) => (before, after),
                _ => {
                    return self.finalize(
                        proposal,
                        false,
                        REJECTED_FALSIFIED_METRICS,
                        None,
                        proposal.model_hash_before.clone(),
                        None,
                        false,
                    );
                }
            };

        let (before_vec, after_vec) =
            match extract_aligned_weight_vectors(weights_before, weights_after) {
                Ok(aligned) => aligned,
                Err(WeightExtractError::StructuralMismatch) => {
                    return self.finalize(
                        proposal,
                        false,
                        REJECTED_FALSIFIED_METRICS,
                        None,
                        proposal.model_hash_before.clone(),
                        None,
                        false,
                    );
                }
                Err(WeightExtractError::InvalidValues) => {
                    return self.finalize(
                        proposal,
                        false,
                        REJECTED_INVALID_METRICS,
                        None,
                        proposal.model_hash_before.clone(),
                        None,
                        false,
                    );
                }
            };

        let recomputed_delta = l2_norm_diff(&before_vec, &after_vec);
        if !is_valid_non_negative_metric(recomputed_delta) {
            return self.finalize(
                proposal,
                false,
                REJECTED_INVALID_METRICS,
                None,
                None,
                None,
                false,
            );
        }
        let recomputed_delta = normalize_zero(recomputed_delta);

        if !math_isclose(
            recomputed_delta,
            declared_delta,
            self.policy.delta_tolerance,
            self.policy.delta_tolerance,
        ) {
            return self.finalize(
                proposal,
                false,
                REJECTED_FALSIFIED_METRICS,
                Some(recomputed_delta),
                proposal.model_hash_before.clone(),
                None,
                false,
            );
        }

        // MG-4 e MG-5: hashes canônicos de pesos e vínculo ao predecessor ativo.
        let (computed_hash_before, computed_hash_after) = match (
            compute_weights_hash(weights_before),
            compute_weights_hash(weights_after),
        ) {
            (Ok(b), Ok(a)) => (b, a),
            _ => {
                return self.finalize(
                    proposal,
                    false,
                    REJECTED_INVALID_METRICS,
                    None,
                    None,
                    None,
                    false,
                );
            }
        };

        let declared_hash_before = match proposal.model_hash_before.as_deref() {
            Some(hash) if !hash.trim().is_empty() => hash.to_string(),
            _ => {
                return self.finalize(
                    proposal,
                    false,
                    REJECTED_STALE_PREDECESSOR,
                    Some(recomputed_delta),
                    None,
                    Some(computed_hash_after),
                    false,
                );
            }
        };

        if self.superseded_hashes.contains(&declared_hash_before) {
            return self.finalize(
                proposal,
                false,
                REJECTED_APPROVAL_REPLAY,
                Some(recomputed_delta),
                Some(declared_hash_before),
                Some(computed_hash_after),
                false,
            );
        }

        // MG-5: bloqueia replay de qualquer transição já aprovada, inclusive zero-delta (before == after).
        if self
            .approved_transitions
            .contains(&(computed_hash_before.clone(), computed_hash_after.clone()))
        {
            return self.finalize(
                proposal,
                false,
                REJECTED_APPROVAL_REPLAY,
                Some(recomputed_delta),
                Some(declared_hash_before),
                Some(computed_hash_after),
                false,
            );
        }

        if declared_hash_before != computed_hash_before {
            return self.finalize(
                proposal,
                false,
                REJECTED_STALE_PREDECESSOR,
                Some(recomputed_delta),
                Some(declared_hash_before),
                Some(computed_hash_after),
                false,
            );
        }

        if self
            .active_model_hash
            .as_deref()
            .is_some_and(|active| active != declared_hash_before)
        {
            return self.finalize(
                proposal,
                false,
                REJECTED_STALE_PREDECESSOR,
                Some(recomputed_delta),
                Some(declared_hash_before),
                Some(computed_hash_after),
                false,
            );
        }

        // Contenção individual e cumulativa (MG-3).
        if recomputed_delta > self.policy.max_delta_norm {
            return self.finalize(
                proposal,
                false,
                REJECTED_DELTA_NORM_VIOLATION,
                Some(recomputed_delta),
                Some(computed_hash_before),
                Some(computed_hash_after),
                false,
            );
        }

        // Recalcula budget_ratio a partir do orçamento cumulativo (não confia cegamente no valor autodeclarado).
        let projected_cumulative = self.cumulative_delta_norm + recomputed_delta;
        let computed_budget_ratio = if self.policy.max_cumulative_delta_norm <= 0.0 {
            if projected_cumulative > 0.0 {
                f64::INFINITY
            } else {
                0.0
            }
        } else {
            projected_cumulative / self.policy.max_cumulative_delta_norm
        };
        let effective_budget_ratio = computed_budget_ratio.max(declared_budget_ratio);

        if projected_cumulative > self.policy.max_cumulative_delta_norm + 1e-12 {
            return self.finalize(
                proposal,
                false,
                REJECTED_CUMULATIVE_BUDGET_EXCEEDED,
                Some(recomputed_delta),
                Some(computed_hash_before),
                Some(computed_hash_after),
                false,
            );
        }

        if effective_budget_ratio > self.policy.max_budget_ratio + 1e-12 {
            return self.finalize(
                proposal,
                false,
                REJECTED_BUDGET_EXHAUSTED,
                Some(recomputed_delta),
                Some(computed_hash_before),
                Some(computed_hash_after),
                false,
            );
        }

        if effective_forgetting > self.policy.max_forgetting_tolerance {
            return self.finalize(
                proposal,
                false,
                REJECTED_CATASTROPHIC_FORGETTING_RISK,
                Some(recomputed_delta),
                Some(computed_hash_before),
                Some(computed_hash_after),
                false,
            );
        }

        self.finalize(
            proposal,
            true,
            AUTHORIZED_FOR_INTEGRATION,
            Some(recomputed_delta),
            Some(computed_hash_before),
            Some(computed_hash_after),
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize(
        &mut self,
        proposal: &GateProposal,
        approved: bool,
        status: &'static str,
        recomputed_delta_norm: Option<f64>,
        model_hash_before: Option<String>,
        model_hash_after: Option<String>,
        record_proposal_id: bool,
    ) -> GateDecision {
        let sequence = self.ledger.len();
        let cumulative_after = if approved {
            normalize_zero(self.cumulative_delta_norm + recomputed_delta_norm.unwrap_or(0.0))
        } else {
            normalize_zero(self.cumulative_delta_norm)
        };

        let proof_json = build_proof_payload_json(
            &self.policy,
            proposal,
            self.active_model_hash.as_deref(),
            approved,
            cumulative_after,
            model_hash_after.as_deref(),
            recomputed_delta_norm,
            sequence,
            status,
        );
        let proof_hash = sha256_hex(proof_json.as_bytes());

        let proposal_id_opt = if proposal.proposal_id.is_empty() {
            None
        } else {
            Some(proposal.proposal_id.clone())
        };
        let target_scope_opt = proposal.target_scope.clone();

        if approved {
            self.cumulative_delta_norm = cumulative_after;
            if let (Some(before), Some(after)) = (&model_hash_before, &model_hash_after) {
                if before != after {
                    self.superseded_hashes.insert(before.clone());
                }
                self.approved_transitions
                    .insert((before.clone(), after.clone()));
            }
            if let Some(after) = &model_hash_after {
                self.active_model_hash = Some(after.clone());
            }
        }

        if record_proposal_id {
            if let Some(pid) = &proposal_id_opt {
                self.consumed_proposal_ids.insert(pid.clone());
            }
        }

        let decision_model_hash_after = if approved {
            model_hash_after.clone()
        } else {
            self.active_model_hash.clone()
        };

        self.ledger.push(LedgerEntry {
            sequence,
            proposal_id: proposal_id_opt,
            target_scope: target_scope_opt,
            model_hash_before,
            model_hash_after,
            recomputed_delta_norm,
            approved,
            status: status.to_string(),
            proof_hash: proof_hash.clone(),
        });

        GateDecision {
            approved,
            status: status.to_string(),
            recomputed_delta_norm,
            model_hash_after: decision_model_hash_after,
            proof_hash,
        }
    }
}

/// Calcula o SHA-256 canônico (64 dígitos hex) de pesos em vetor ou mapa,
/// correspondendo bit-a-bit a `compute_weights_hash` em `gate.py`.
pub fn compute_weights_hash(weights: &WeightPayload) -> Result<String, GateError> {
    let mut canonical = String::new();
    match weights {
        WeightPayload::Vector { shape, data } => {
            validate_finite_tensor(shape, data)?;
            canonical.push_str("{\"data\":[");
            for (idx, &v) in data.iter().enumerate() {
                if idx > 0 {
                    canonical.push(',');
                }
                push_canonical_f64(&mut canonical, normalize_zero(v));
            }
            canonical.push_str("],\"kind\":\"array\",\"shape\":");
            push_shape(&mut canonical, shape);
            canonical.push('}');
        }
        WeightPayload::Map(map) => {
            if map.is_empty() {
                return Err(GateError::InvalidWeights(
                    "dicionário de pesos vazio".into(),
                ));
            }
            canonical.push_str("{\"items\":[");
            for (entry_idx, (key, tensor)) in map.iter().enumerate() {
                if key.is_empty() {
                    return Err(GateError::InvalidWeights("chave de peso inválida".into()));
                }
                validate_finite_tensor(&tensor.shape, &tensor.data)?;
                if entry_idx > 0 {
                    canonical.push(',');
                }
                canonical.push('[');
                push_json_string(&mut canonical, key);
                canonical.push_str(",{\"data\":[");
                for (idx, &v) in tensor.data.iter().enumerate() {
                    if idx > 0 {
                        canonical.push(',');
                    }
                    push_canonical_f64(&mut canonical, normalize_zero(v));
                }
                canonical.push_str("],\"shape\":");
                push_shape(&mut canonical, &tensor.shape);
                canonical.push_str("}]");
            }
            canonical.push_str("],\"kind\":\"mapping\"}");
        }
    }
    Ok(sha256_hex(canonical.as_bytes()))
}

enum WeightExtractError {
    StructuralMismatch,
    InvalidValues,
}

fn push_shape(out: &mut String, shape: &[usize]) {
    out.push('[');
    for (idx, dim) in shape.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&dim.to_string());
    }
    out.push(']');
}

fn validate_finite_tensor(shape: &[usize], values: &[f64]) -> Result<(), GateError> {
    if values.is_empty() || shape.is_empty() {
        return Err(GateError::InvalidWeights("vetor ou matriz vazia".into()));
    }
    let expected_len = shape
        .iter()
        .try_fold(1usize, |acc, &dim| acc.checked_mul(dim))
        .ok_or_else(|| GateError::InvalidWeights("overflow no produto da forma do tensor".into()))?;
    if expected_len == 0 || expected_len != values.len() {
        return Err(GateError::InvalidWeights(
            "forma do tensor incompatível com o número de elementos".into(),
        ));
    }
    if values.iter().any(|v| !v.is_finite()) {
        return Err(GateError::InvalidWeights("contém NaN ou infinito".into()));
    }
    Ok(())
}

fn extract_aligned_weight_vectors(
    before: &WeightPayload,
    after: &WeightPayload,
) -> Result<(Vec<f64>, Vec<f64>), WeightExtractError> {
    match (before, after) {
        (
            WeightPayload::Vector {
                shape: b_shape,
                data: b,
            },
            WeightPayload::Vector {
                shape: a_shape,
                data: a,
            },
        ) => {
            validate_finite_tensor(b_shape, b).map_err(|_| WeightExtractError::InvalidValues)?;
            validate_finite_tensor(a_shape, a).map_err(|_| WeightExtractError::InvalidValues)?;
            if b_shape != a_shape || b.len() != a.len() {
                return Err(WeightExtractError::StructuralMismatch);
            }
            Ok((
                b.iter().map(|&v| normalize_zero(v)).collect(),
                a.iter().map(|&v| normalize_zero(v)).collect(),
            ))
        }
        (WeightPayload::Map(b_map), WeightPayload::Map(a_map)) => {
            if b_map.is_empty() || a_map.is_empty() {
                return Err(WeightExtractError::StructuralMismatch);
            }
            if b_map.len() != a_map.len()
                || !b_map.keys().zip(a_map.keys()).all(|(bk, ak)| bk == ak)
            {
                return Err(WeightExtractError::StructuralMismatch);
            }
            let mut b_flat = Vec::new();
            let mut a_flat = Vec::new();
            for (key, b_tensor) in b_map {
                if key.is_empty() {
                    return Err(WeightExtractError::InvalidValues);
                }
                let a_tensor = a_map
                    .get(key)
                    .ok_or(WeightExtractError::StructuralMismatch)?;
                validate_finite_tensor(&b_tensor.shape, &b_tensor.data)
                    .map_err(|_| WeightExtractError::InvalidValues)?;
                validate_finite_tensor(&a_tensor.shape, &a_tensor.data)
                    .map_err(|_| WeightExtractError::InvalidValues)?;
                if b_tensor.shape != a_tensor.shape || b_tensor.data.len() != a_tensor.data.len() {
                    return Err(WeightExtractError::StructuralMismatch);
                }
                b_flat.extend(b_tensor.data.iter().map(|&v| normalize_zero(v)));
                a_flat.extend(a_tensor.data.iter().map(|&v| normalize_zero(v)));
            }
            Ok((b_flat, a_flat))
        }
        _ => Err(WeightExtractError::StructuralMismatch),
    }
}

fn is_valid_non_negative_metric(value: f64) -> bool {
    value.is_finite() && value >= 0.0
}

pub fn is_forbidden_scope(scope: &str) -> bool {
    let lowered = scope.trim().to_ascii_lowercase();
    if lowered.is_empty() {
        return true;
    }
    FORBIDDEN_SCOPE_TOKENS
        .iter()
        .any(|token| lowered.contains(token))
}

pub fn targets_protected_authority(value: &str) -> bool {
    let normalized = value.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        return false;
    }
    FORBIDDEN_AUTHORITY_TOKENS
        .iter()
        .any(|token| normalized.contains(token))
}

fn normalize_zero(value: f64) -> f64 {
    if value == 0.0 {
        0.0
    } else {
        value
    }
}

fn l2_norm_diff(before: &[f64], after: &[f64]) -> f64 {
    let sum_sq: f64 = before
        .iter()
        .zip(after.iter())
        .map(|(&b, &a)| {
            let d = a - b;
            d * d
        })
        .sum();
    sum_sq.sqrt()
}

fn math_isclose(a: f64, b: f64, rel_tol: f64, abs_tol: f64) -> bool {
    if a == b {
        return true;
    }
    if !a.is_finite() || !b.is_finite() {
        return false;
    }
    (a - b).abs() <= (rel_tol * a.abs().max(b.abs())).max(abs_tol)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[allow(clippy::too_many_arguments)]
fn build_proof_payload_json(
    policy: &GatePolicy,
    proposal: &GateProposal,
    active_model_hash_before: Option<&str>,
    approved: bool,
    cumulative_delta_norm_after: f64,
    model_hash_after: Option<&str>,
    recomputed_delta_norm: Option<f64>,
    sequence: usize,
    status: &str,
) -> String {
    let mut out = String::with_capacity(512);
    out.push_str("{\"decision\":{\"active_model_hash_before\":");
    push_opt_string(&mut out, active_model_hash_before);
    out.push_str(",\"approved\":");
    out.push_str(if approved { "true" } else { "false" });
    out.push_str(",\"cumulative_delta_norm_after\":");
    push_canonical_f64(&mut out, cumulative_delta_norm_after);
    out.push_str(",\"model_hash_after\":");
    push_opt_string(&mut out, model_hash_after);
    out.push_str(",\"recomputed_delta_norm\":");
    match recomputed_delta_norm {
        Some(v) => push_canonical_f64(&mut out, v),
        None => out.push_str("null"),
    }
    out.push_str(",\"sequence\":");
    out.push_str(&sequence.to_string());
    out.push_str(",\"status\":");
    push_json_string(&mut out, status);
    out.push_str("},\"policy\":");
    policy.write_canonical_json(&mut out);
    out.push_str(",\"proposal\":{\"budget_ratio\":");
    push_canonical_f64(&mut out, proposal.budget_ratio);
    out.push_str(",\"delta_norm\":");
    push_canonical_f64(&mut out, proposal.delta_norm);
    out.push_str(",\"forgetting_estimate\":");
    push_canonical_f64(&mut out, proposal.forgetting_estimate);
    out.push_str(",\"model_hash_before\":");
    push_opt_string(&mut out, proposal.model_hash_before.as_deref());
    out.push_str(",\"proposal_id\":");
    push_json_string(&mut out, &proposal.proposal_id);
    out.push_str(",\"target_scope\":");
    push_opt_string(&mut out, proposal.target_scope.as_deref());
    out.push_str(",\"weights_after\":");
    push_opt_weights(&mut out, proposal.weights_after.as_ref());
    out.push_str(",\"weights_before\":");
    push_opt_weights(&mut out, proposal.weights_before.as_ref());
    out.push_str("}}");
    out
}

fn push_json_string(out: &mut String, s: &str) {
    let encoded = serde_json::to_string(s).expect("serialização de string JSON é infalível");
    out.push_str(&encoded);
}

fn push_opt_string(out: &mut String, opt: Option<&str>) {
    match opt {
        Some(s) => push_json_string(out, s),
        None => out.push_str("null"),
    }
}

fn push_opt_weights(out: &mut String, opt: Option<&WeightPayload>) {
    match opt {
        None => out.push_str("null"),
        Some(WeightPayload::Vector { data, .. }) => {
            out.push('[');
            for (idx, &v) in data.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                push_canonical_f64(out, v);
            }
            out.push(']');
        }
        Some(WeightPayload::Map(map)) => {
            out.push('{');
            for (entry_idx, (key, tensor)) in map.iter().enumerate() {
                if entry_idx > 0 {
                    out.push(',');
                }
                push_json_string(out, key);
                out.push_str(":[");
                for (idx, &v) in tensor.data.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    push_canonical_f64(out, v);
                }
                out.push(']');
            }
            out.push('}');
        }
    }
}

/// Formata `f64` de forma canônica idêntica a `_canonicalize` + `json.dumps` em Python:
/// - `NaN` -> `{"__float__":"NaN"}`
/// - `+Inf` -> `{"__float__":"Infinity"}`
/// - `-Inf` -> `{"__float__":"-Infinity"}`
/// - `-0.0` / `0.0` -> `0.0`
/// - Finitos: notação científica quando expoente < -4 ou >= 16 (expoente com sinal e >= 2 dígitos),
///   caso contrário ponto fixo com `.0` para inteiros.
fn push_canonical_f64(out: &mut String, value: f64) {
    if value.is_nan() {
        out.push_str("{\"__float__\":\"NaN\"}");
        return;
    }
    if value.is_infinite() {
        if value.is_sign_positive() {
            out.push_str("{\"__float__\":\"Infinity\"}");
        } else {
            out.push_str("{\"__float__\":\"-Infinity\"}");
        }
        return;
    }
    if value == 0.0 {
        out.push_str("0.0");
        return;
    }
    let abs_val = if value < 0.0 {
        out.push('-');
        -value
    } else {
        value
    };

    let sci = format!("{abs_val:e}");
    let (mantissa_str, exp_str) = sci
        .split_once('e')
        .expect("formatação {:e} sempre contém 'e'");
    let exp: i32 = exp_str
        .parse()
        .expect("expoente de {:e} é sempre um inteiro válido");
    let digits: String = mantissa_str.chars().filter(|&c| c != '.').collect();

    if !(-4..16).contains(&exp) {
        if digits.len() == 1 {
            out.push_str(&digits);
        } else {
            out.push_str(&digits[..1]);
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        if exp >= 0 {
            out.push('+');
        } else {
            out.push('-');
        }
        let abs_exp = exp.unsigned_abs();
        if abs_exp < 10 {
            out.push('0');
        }
        out.push_str(&abs_exp.to_string());
    } else {
        let point_pos = exp + 1;
        if point_pos <= 0 {
            out.push_str("0.");
            for _ in 0..(-point_pos) {
                out.push('0');
            }
            out.push_str(&digits);
        } else if (point_pos as usize) < digits.len() {
            let split = point_pos as usize;
            out.push_str(&digits[..split]);
            out.push('.');
            out.push_str(&digits[split..]);
        } else {
            out.push_str(&digits);
            for _ in 0..(point_pos as usize - digits.len()) {
                out.push('0');
            }
            out.push_str(".0");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fmt_f64(v: f64) -> String {
        let mut s = String::new();
        push_canonical_f64(&mut s, v);
        s
    }

    #[test]
    fn canonical_f64_matches_python_json_dumps() {
        assert_eq!(fmt_f64(0.0), "0.0");
        assert_eq!(fmt_f64(-0.0), "0.0");
        assert_eq!(fmt_f64(1.0), "1.0");
        assert_eq!(fmt_f64(-2.0), "-2.0");
        assert_eq!(fmt_f64(0.5), "0.5");
        assert_eq!(fmt_f64(0.15), "0.15");
        assert_eq!(fmt_f64(10.0), "10.0");
        assert_eq!(fmt_f64(1e-4), "0.0001");
        assert_eq!(fmt_f64(1e-5), "1e-05");
        assert_eq!(fmt_f64(1e-6), "1e-06");
        assert_eq!(fmt_f64(1.25e-5), "1.25e-05");
        assert_eq!(fmt_f64(1e15), "1000000000000000.0");
        assert_eq!(fmt_f64(1e16), "1e+16");
        assert_eq!(fmt_f64(f64::NAN), "{\"__float__\":\"NaN\"}");
        assert_eq!(fmt_f64(f64::INFINITY), "{\"__float__\":\"Infinity\"}");
        assert_eq!(fmt_f64(f64::NEG_INFINITY), "{\"__float__\":\"-Infinity\"}");
    }

    #[test]
    fn negative_zero_weights_hash_identically_to_positive_zero() {
        let pos = WeightPayload::vector(vec![0.0, 1.0, -2.0]);
        let neg = WeightPayload::vector(vec![-0.0, 1.0, -2.0]);
        assert_eq!(
            compute_weights_hash(&pos).unwrap(),
            compute_weights_hash(&neg).unwrap()
        );
    }
}
