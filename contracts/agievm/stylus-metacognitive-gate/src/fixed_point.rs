//! Núcleo determinístico em ponto fixo (sem `f64`) do MetacognitiveGate (MG-1 a MG-7)
//! e verificação criptográfica Ed25519 estrita.
//!
//! Todas as grandezas reais são representadas por inteiros escalados por `FIXED_SCALE = 1_000_000` (10^6),
//! garantindo determinismo bit-a-bit entre WASM (Arbitrum Stylus), testes nativos Rust e clientes Python.

extern crate alloc;

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use ed25519_compact::sha512::Hash as Sha512Hash;
use ed25519_compact::{PublicKey, Signature};

/// Hash determinístico de 32 bytes baseado em SHA-512 (primeiros 32 bytes), reutilizando
/// o núcleo SHA-512 já embutido pelo verificador Ed25519 para minimizar o bytecode WASM Stylus.
pub struct CompactHash32 {
    inner: Sha512Hash,
}

impl CompactHash32 {
    pub fn new() -> Self {
        Self {
            inner: Sha512Hash::new(),
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    pub fn finalize(self) -> [u8; 32] {
        let full = self.inner.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&full[..32]);
        out
    }
}

impl Default for CompactHash32 {
    fn default() -> Self {
        Self::new()
    }
}

/// Fator de escala de ponto fixo (10^6 = 6 casas decimais).
pub const FIXED_SCALE: u64 = 1_000_000;

/// Limites padrão da política (paridade com `arkhe-metacognition/src/gate.rs`).
pub const DEFAULT_MAX_DELTA_NORM_FP: u64 = 5_000_000; // 5.0
pub const DEFAULT_MAX_BUDGET_RATIO_FP: u64 = 800_000; // 0.8
pub const DEFAULT_MAX_FORGETTING_TOLERANCE_FP: u64 = 150_000; // 0.15
pub const DEFAULT_MAX_CUMULATIVE_DELTA_NORM_FP: u64 = 10_000_000; // 10.0
pub const DEFAULT_DELTA_TOLERANCE_FP: u64 = 1; // 1e-6

/// Códigos de status canônicos emitidos pelo gate.
pub const STATUS_AUTHORIZED_FOR_INTEGRATION: u8 = 0;
pub const STATUS_REJECTED_INVALID_SIGNATURE: u8 = 1;
pub const STATUS_REJECTED_UNAUTHORIZED_SIGNER: u8 = 2;
pub const STATUS_REJECTED_INVALID_METRICS: u8 = 3;
pub const STATUS_REJECTED_AUTHORITY_VIOLATION: u8 = 4;
pub const STATUS_REJECTED_APPROVAL_REPLAY: u8 = 5;
pub const STATUS_REJECTED_FALSIFIED_METRICS: u8 = 6;
pub const STATUS_REJECTED_STALE_PREDECESSOR: u8 = 7;
pub const STATUS_REJECTED_DELTA_NORM_VIOLATION: u8 = 8;
pub const STATUS_REJECTED_BUDGET_EXHAUSTED: u8 = 9;
pub const STATUS_REJECTED_CATASTROPHIC_FORGETTING_RISK: u8 = 10;
pub const STATUS_REJECTED_CUMULATIVE_BUDGET_EXCEEDED: u8 = 11;
pub const STATUS_REJECTED_NO_MANDATE: u8 = 12;

pub const DEFAULT_ALLOWED_SCOPES: &[&str] = &[
    "lifelong_projector.encoder",
    "meta_controller.parameters",
    "meta_controller.replay_capacity",
];

const FORBIDDEN_SCOPE_TOKENS: &[&str] = &[
    "gate",
    "policy",
    "authority",
    "ethics",
    "ledger",
    "metacognitive",
    "self_model.limits",
];

const WEIGHTS_HASH_DOMAIN: &[u8] = b"arkhe:fp-weights:v1";
const PROPOSAL_SIGNING_DOMAIN: &[u8] = b"arkhe:stylus-gate:proposal:v1";
const PROOF_HASH_DOMAIN: &[u8] = b"arkhe:stylus-gate:proof:v1";
const TRANSITION_KEY_DOMAIN: &[u8] = b"arkhe:stylus-gate:transition:v1";

/// Retorna o nome canônico de um código de status.
pub fn status_name(code: u8) -> &'static str {
    match code {
        STATUS_AUTHORIZED_FOR_INTEGRATION => "AUTHORIZED_FOR_INTEGRATION",
        STATUS_REJECTED_INVALID_SIGNATURE => "REJECTED_INVALID_SIGNATURE",
        STATUS_REJECTED_UNAUTHORIZED_SIGNER => "REJECTED_UNAUTHORIZED_SIGNER",
        STATUS_REJECTED_INVALID_METRICS => "REJECTED_INVALID_METRICS",
        STATUS_REJECTED_AUTHORITY_VIOLATION => "REJECTED_AUTHORITY_VIOLATION",
        STATUS_REJECTED_APPROVAL_REPLAY => "REJECTED_APPROVAL_REPLAY",
        STATUS_REJECTED_FALSIFIED_METRICS => "REJECTED_FALSIFIED_METRICS",
        STATUS_REJECTED_STALE_PREDECESSOR => "REJECTED_STALE_PREDECESSOR",
        STATUS_REJECTED_DELTA_NORM_VIOLATION => "REJECTED_DELTA_NORM_VIOLATION",
        STATUS_REJECTED_BUDGET_EXHAUSTED => "REJECTED_BUDGET_EXHAUSTED",
        STATUS_REJECTED_CATASTROPHIC_FORGETTING_RISK => "REJECTED_CATASTROPHIC_FORGETTING_RISK",
        STATUS_REJECTED_CUMULATIVE_BUDGET_EXCEEDED => "REJECTED_CUMULATIVE_BUDGET_EXCEEDED",
        STATUS_REJECTED_NO_MANDATE => "REJECTED_NO_MANDATE",
        _ => "REJECTED_UNKNOWN",
    }
}

/// Verifica se o mandato conjunto DAODAO + Agents DAO está ativo, não revogado,
/// não consumido e não expirado no timestamp `now_ts` (fail-closed).
pub fn is_dual_dao_mandate_valid(
    daodao_approved: bool,
    agents_dao_approved: bool,
    revoked: bool,
    consumed: bool,
    expires_at: u64,
    now_ts: u64,
) -> bool {
    daodao_approved
        && agents_dao_approved
        && !revoked
        && !consumed
        && expires_at > 0
        && now_ts < expires_at
}

/// Raiz quadrada inteira exata (`floor(sqrt(n))`) sem ponto flutuante e sem divisão `u128`.
pub fn isqrt_u128(n: u128) -> u128 {
    let mut rem = n;
    let mut res = 0u128;
    let mut bit = 1u128 << 126;
    while bit > rem {
        bit >>= 2;
    }
    while bit != 0 {
        let trial = res + bit;
        if rem >= trial {
            rem -= trial;
            res = (res >> 1) + bit;
        } else {
            res >>= 1;
        }
        bit >>= 2;
    }
    res
}

/// Verifica se um escopo contém tokens proibidos ou está vazio (MG-6), sem alocação.
pub fn is_forbidden_scope(scope: &str) -> bool {
    let trimmed = scope.trim().as_bytes();
    if trimmed.is_empty() {
        return true;
    }
    FORBIDDEN_SCOPE_TOKENS.iter().any(|token| {
        let needle = token.as_bytes();
        trimmed.len() >= needle.len()
            && trimmed
                .windows(needle.len())
                .any(|w| w.eq_ignore_ascii_case(needle))
    })
}

/// Calcula o hash SHA-256 de um nome de escopo (normalizado sem espaços extras).
pub fn compute_scope_hash(scope: &str) -> [u8; 32] {
    let mut hasher = CompactHash32::new();
    hasher.update(b"arkhe:stylus-gate:scope:v1");
    hasher.update(scope.trim().as_bytes());
    hasher.finalize()
}

/// Recomputa a norma L2 em ponto fixo (`FIXED_SCALE`) a partir dos vetores quantizados `before` e `after` (MG-1).
///
/// Retorna `None` se os vetores estiverem vazios, tiverem comprimentos diferentes ou ocorrer overflow.
pub fn recompute_l2_delta_fp(before: &[i64], after: &[i64]) -> Option<u64> {
    if before.is_empty() || before.len() != after.len() {
        return None;
    }
    let mut sum_sq: u128 = 0;
    for (&b, &a) in before.iter().zip(after.iter()) {
        let diff = (a as i128).checked_sub(b as i128)?.unsigned_abs();
        let sq = diff.checked_mul(diff)?;
        sum_sq = sum_sq.checked_add(sq)?;
    }
    let root = isqrt_u128(sum_sq);
    u64::try_from(root).ok()
}

/// Decodifica um vetor de pesos quantizados `i64` codificados em big-endian empacotado (8 bytes por peso).
pub fn decode_packed_i64_be(raw: &[u8]) -> Option<Vec<i64>> {
    let (chunks, rem) = raw.as_chunks::<8>();
    if chunks.is_empty() || !rem.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        out.push(i64::from_be_bytes(*chunk));
    }
    Some(out)
}

/// Recomputa a norma L2 em ponto fixo diretamente sobre bytes `i64` big-endian empacotados (zero alocação).
pub fn recompute_l2_delta_fp_packed(before_raw: &[u8], after_raw: &[u8]) -> Option<u64> {
    let (b_chunks, b_rem) = before_raw.as_chunks::<8>();
    let (a_chunks, a_rem) = after_raw.as_chunks::<8>();
    if b_chunks.is_empty()
        || !b_rem.is_empty()
        || !a_rem.is_empty()
        || b_chunks.len() != a_chunks.len()
    {
        return None;
    }
    let mut sum_sq: u128 = 0;
    for (bc, ac) in b_chunks.iter().zip(a_chunks.iter()) {
        let b = i64::from_be_bytes(*bc);
        let a = i64::from_be_bytes(*ac);
        let diff = (a as i128).checked_sub(b as i128)?.unsigned_abs();
        let sq = diff.checked_mul(diff)?;
        sum_sq = sum_sq.checked_add(sq)?;
    }
    u64::try_from(isqrt_u128(sum_sq)).ok()
}

/// Calcula o hash SHA-256 canônico diretamente sobre bytes `i64` big-endian empacotados (zero alocação).
pub fn compute_weights_hash_fp_packed(raw: &[u8]) -> Option<[u8; 32]> {
    if raw.is_empty() || !raw.len().is_multiple_of(8) {
        return None;
    }
    let count = (raw.len() / 8) as u64;
    let mut hasher = CompactHash32::new();
    hasher.update(WEIGHTS_HASH_DOMAIN);
    hasher.update(&count.to_be_bytes());
    hasher.update(raw);
    Some(hasher.finalize())
}

/// Verifica se um escopo em bytes contém tokens proibidos ou está vazio (MG-6), sem alocação.
pub fn is_forbidden_scope_bytes(scope: &[u8]) -> bool {
    let mut start = 0;
    while start < scope.len() && scope[start].is_ascii_whitespace() {
        start += 1;
    }
    let mut end = scope.len();
    while end > start && scope[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    let trimmed = &scope[start..end];
    if trimmed.is_empty() {
        return true;
    }
    for token in FORBIDDEN_SCOPE_TOKENS {
        let needle = token.as_bytes();
        if trimmed.len() >= needle.len() {
            let limit = trimmed.len() - needle.len();
            for i in 0..=limit {
                if trimmed[i..i + needle.len()].eq_ignore_ascii_case(needle) {
                    return true;
                }
            }
        }
    }
    false
}

/// Calcula o hash determinístico (32 bytes) de um escopo em bytes (normalizado sem espaços ASCII nas bordas).
pub fn compute_scope_hash_bytes(scope: &[u8]) -> [u8; 32] {
    let mut start = 0;
    while start < scope.len() && scope[start].is_ascii_whitespace() {
        start += 1;
    }
    let mut end = scope.len();
    while end > start && scope[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    let mut hasher = CompactHash32::new();
    hasher.update(b"arkhe:stylus-gate:scope:v1");
    hasher.update(&scope[start..end]);
    hasher.finalize()
}

/// Verifica se `recomputed` está dentro da tolerância (`delta_tolerance_fp`) em relação a `declared` (MG-1).
///
/// Equivalente inteiro sem divisão: `|a - b| * FIXED_SCALE <= max(abs_tol * FIXED_SCALE, abs_tol * max(a, b))`.
pub fn within_tolerance_fp(recomputed: u64, declared: u64, delta_tolerance_fp: u64) -> bool {
    let scale = FIXED_SCALE as u128;
    let tol = delta_tolerance_fp as u128;
    let diff_scaled = (recomputed.abs_diff(declared) as u128) * scale;
    let rel_bound = (recomputed.max(declared) as u128) * tol;
    let abs_bound = tol * scale;
    diff_scaled <= rel_bound.max(abs_bound)
}

/// Calcula o hash SHA-256 canônico de um vetor de pesos quantizados em ponto fixo (`i64`) (MG-4).
pub fn compute_weights_hash_fp(weights: &[i64]) -> Option<[u8; 32]> {
    if weights.is_empty() {
        return None;
    }
    let mut hasher = CompactHash32::new();
    hasher.update(WEIGHTS_HASH_DOMAIN);
    hasher.update(&(weights.len() as u64).to_be_bytes());
    for &w in weights {
        hasher.update(&w.to_be_bytes());
    }
    Some(hasher.finalize())
}

/// Calcula a chave canônica de transição `(hash_before, hash_after)` para anti-replay (MG-5).
pub fn compute_transition_key(hash_before: &[u8; 32], hash_after: &[u8; 32]) -> [u8; 32] {
    let mut hasher = CompactHash32::new();
    hasher.update(TRANSITION_KEY_DOMAIN);
    hasher.update(hash_before);
    hasher.update(hash_after);
    hasher.finalize()
}

/// Calcula o digest canônico de 32 bytes assinado via Ed25519 para submissão de transição.
#[allow(clippy::too_many_arguments)]
pub fn compute_proposal_signing_digest(
    proposal_id: &[u8; 32],
    model_id_after: &[u8; 32],
    target_model_address: &[u8; 20],
    model_hash_before: &[u8; 32],
    model_hash_after: &[u8; 32],
    scope_hash: &[u8; 32],
    declared_delta_norm_fp: u64,
    budget_ratio_fp: u64,
    forgetting_estimate_fp: u64,
    nonce: u64,
) -> [u8; 32] {
    let mut hasher = CompactHash32::new();
    hasher.update(PROPOSAL_SIGNING_DOMAIN);
    hasher.update(proposal_id);
    hasher.update(model_id_after);
    hasher.update(target_model_address);
    hasher.update(model_hash_before);
    hasher.update(model_hash_after);
    hasher.update(scope_hash);
    hasher.update(&declared_delta_norm_fp.to_be_bytes());
    hasher.update(&budget_ratio_fp.to_be_bytes());
    hasher.update(&forgetting_estimate_fp.to_be_bytes());
    hasher.update(&nonce.to_be_bytes());
    hasher.finalize()
}

/// Calcula o `proof_hash` SHA-256 determinístico da decisão registrada no ledger (MG-7).
#[allow(clippy::too_many_arguments)]
pub fn compute_proof_hash_fp(
    sequence: u64,
    proposal_id: &[u8; 32],
    scope_hash: &[u8; 32],
    active_model_hash_before: &[u8; 32],
    model_hash_after: &[u8; 32],
    recomputed_delta_norm_fp: u64,
    cumulative_delta_norm_after_fp: u64,
    approved: bool,
    status_code: u8,
) -> [u8; 32] {
    let mut hasher = CompactHash32::new();
    hasher.update(PROOF_HASH_DOMAIN);
    hasher.update(&sequence.to_be_bytes());
    hasher.update(proposal_id);
    hasher.update(scope_hash);
    hasher.update(active_model_hash_before);
    hasher.update(model_hash_after);
    hasher.update(&recomputed_delta_norm_fp.to_be_bytes());
    hasher.update(&cumulative_delta_norm_after_fp.to_be_bytes());
    hasher.update(&[u8::from(approved), status_code]);
    hasher.finalize()
}

/// Verificação criptográfica Ed25519 estrita (`ed25519-compact`, `no_std`, `opt_size`) sem ponto flutuante.
///
/// Rejeita chaves públicas de pequena ordem e assinaturas não canônicas / maleáveis.
pub fn verify_ed25519_strict(pubkey_bytes: &[u8], message: &[u8], signature_bytes: &[u8]) -> bool {
    let Ok(pk) = PublicKey::from_slice(pubkey_bytes) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(signature_bytes) else {
        return false;
    };
    pk.verify(message, &sig).is_ok()
}

/// Política imutável do gate em ponto fixo (MG-6) para testes e execução compartilhada.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixedPointPolicy {
    pub max_delta_norm_fp: u64,
    pub max_budget_ratio_fp: u64,
    pub max_forgetting_tolerance_fp: u64,
    pub max_cumulative_delta_norm_fp: u64,
    pub delta_tolerance_fp: u64,
    pub allowed_scope_hashes: BTreeSet<[u8; 32]>,
}

impl Default for FixedPointPolicy {
    fn default() -> Self {
        let allowed_scope_hashes = DEFAULT_ALLOWED_SCOPES
            .iter()
            .map(|s| compute_scope_hash(s))
            .collect();
        Self {
            max_delta_norm_fp: DEFAULT_MAX_DELTA_NORM_FP,
            max_budget_ratio_fp: DEFAULT_MAX_BUDGET_RATIO_FP,
            max_forgetting_tolerance_fp: DEFAULT_MAX_FORGETTING_TOLERANCE_FP,
            max_cumulative_delta_norm_fp: DEFAULT_MAX_CUMULATIVE_DELTA_NORM_FP,
            delta_tolerance_fp: DEFAULT_DELTA_TOLERANCE_FP,
            allowed_scope_hashes,
        }
    }
}

/// Proposta assinada de transição de modelo avaliada pelo gate unificado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedTransitionProposal {
    pub proposal_id: [u8; 32],
    pub model_id_after: [u8; 32],
    pub target_model_address: [u8; 20],
    pub target_scope: String,
    pub model_hash_before: [u8; 32],
    pub declared_delta_norm_fp: u64,
    pub budget_ratio_fp: u64,
    pub forgetting_estimate_fp: u64,
    pub nonce: u64,
    pub weights_before: Vec<i64>,
    pub weights_after: Vec<i64>,
    pub signer_pubkey: [u8; 32],
    pub signature: [u8; 64],
}

/// Decisão determinística emitida pelo gate em ponto fixo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixedPointDecision {
    pub approved: bool,
    pub status_code: u8,
    pub recomputed_delta_norm_fp: u64,
    pub model_hash_after: [u8; 32],
    pub proof_hash: [u8; 32],
    pub sequence: u64,
    pub ledger_recorded: bool,
}

/// Entrada append-only do ledger (MG-5 / MG-7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixedPointLedgerEntry {
    pub sequence: u64,
    pub proposal_id: [u8; 32],
    pub scope_hash: [u8; 32],
    pub model_hash_before: [u8; 32],
    pub model_hash_after: [u8; 32],
    pub recomputed_delta_norm_fp: u64,
    pub approved: bool,
    pub status_code: u8,
    pub proof_hash: [u8; 32],
}

/// Motor de estado em memória com paridade exata ao contrato Arbitrum Stylus.
#[derive(Debug, Clone)]
pub struct FixedPointGateEngine {
    pub policy: FixedPointPolicy,
    pub authorized_signer: [u8; 32],
    pub active_model_hash: [u8; 32],
    pub active_model_id: [u8; 32],
    pub cumulative_delta_norm_fp: u64,
    pub consumed_proposals: BTreeSet<[u8; 32]>,
    pub superseded_hashes: BTreeSet<[u8; 32]>,
    pub approved_transitions: BTreeSet<[u8; 32]>,
    pub ledger: Vec<FixedPointLedgerEntry>,
}

impl FixedPointGateEngine {
    pub fn new(
        policy: FixedPointPolicy,
        authorized_signer: [u8; 32],
        initial_model_hash: [u8; 32],
        initial_model_id: [u8; 32],
    ) -> Self {
        Self {
            policy,
            authorized_signer,
            active_model_hash: initial_model_hash,
            active_model_id: initial_model_id,
            cumulative_delta_norm_fp: 0,
            consumed_proposals: BTreeSet::new(),
            superseded_hashes: BTreeSet::new(),
            approved_transitions: BTreeSet::new(),
            ledger: Vec::new(),
        }
    }

    /// Avalia uma proposta assinada com verificação Ed25519 prévia a qualquer mutação de estado.
    pub fn submit_transition(&mut self, proposal: &SignedTransitionProposal) -> FixedPointDecision {
        // Requisito 3: verificar signatário autorizado e assinatura Ed25519 ANTES de mutar estado.
        if proposal.signer_pubkey != self.authorized_signer {
            return FixedPointDecision {
                approved: false,
                status_code: STATUS_REJECTED_UNAUTHORIZED_SIGNER,
                recomputed_delta_norm_fp: 0,
                model_hash_after: self.active_model_hash,
                proof_hash: [0u8; 32],
                sequence: self.ledger.len() as u64,
                ledger_recorded: false,
            };
        }

        let computed_hash_after_for_sig =
            compute_weights_hash_fp(&proposal.weights_after).unwrap_or([0u8; 32]);
        let scope_hash = compute_scope_hash(&proposal.target_scope);
        let signing_digest = compute_proposal_signing_digest(
            &proposal.proposal_id,
            &proposal.model_id_after,
            &proposal.target_model_address,
            &proposal.model_hash_before,
            &computed_hash_after_for_sig,
            &scope_hash,
            proposal.declared_delta_norm_fp,
            proposal.budget_ratio_fp,
            proposal.forgetting_estimate_fp,
            proposal.nonce,
        );

        if !verify_ed25519_strict(
            &proposal.signer_pubkey,
            &signing_digest,
            &proposal.signature,
        ) {
            return FixedPointDecision {
                approved: false,
                status_code: STATUS_REJECTED_INVALID_SIGNATURE,
                recomputed_delta_norm_fp: 0,
                model_hash_after: self.active_model_hash,
                proof_hash: [0u8; 32],
                sequence: self.ledger.len() as u64,
                ledger_recorded: false,
            };
        }

        // MG-2: proposal_id e model_id_after não podem ser zero.
        if proposal.proposal_id == [0u8; 32]
            || proposal.model_id_after == [0u8; 32]
            || proposal.target_model_address == [0u8; 20]
        {
            return self.finalize(
                proposal,
                scope_hash,
                false,
                STATUS_REJECTED_INVALID_METRICS,
                0,
                [0u8; 32],
                false,
            );
        }

        // MG-6: validação de escopo e bloqueio de tokens proibidos.
        if is_forbidden_scope(&proposal.target_scope)
            || !self.policy.allowed_scope_hashes.contains(&scope_hash)
        {
            return self.finalize(
                proposal,
                scope_hash,
                false,
                STATUS_REJECTED_AUTHORITY_VIOLATION,
                0,
                [0u8; 32],
                false,
            );
        }

        // MG-5: bloqueio de replay de proposal_id já consumido.
        if self.consumed_proposals.contains(&proposal.proposal_id) {
            return self.finalize(
                proposal,
                scope_hash,
                false,
                STATUS_REJECTED_APPROVAL_REPLAY,
                0,
                [0u8; 32],
                false,
            );
        }

        // MG-1 e MG-2: pesos não vazios, comprimento alinhado e recomputação L2 em ponto fixo.
        if proposal.weights_before.is_empty() || proposal.weights_after.is_empty() {
            return self.finalize(
                proposal,
                scope_hash,
                false,
                STATUS_REJECTED_FALSIFIED_METRICS,
                0,
                [0u8; 32],
                false,
            );
        }
        if proposal.weights_before.len() != proposal.weights_after.len() {
            return self.finalize(
                proposal,
                scope_hash,
                false,
                STATUS_REJECTED_FALSIFIED_METRICS,
                0,
                [0u8; 32],
                false,
            );
        }

        let Some(recomputed_delta_fp) =
            recompute_l2_delta_fp(&proposal.weights_before, &proposal.weights_after)
        else {
            return self.finalize(
                proposal,
                scope_hash,
                false,
                STATUS_REJECTED_INVALID_METRICS,
                0,
                [0u8; 32],
                false,
            );
        };

        if !within_tolerance_fp(
            recomputed_delta_fp,
            proposal.declared_delta_norm_fp,
            self.policy.delta_tolerance_fp,
        ) {
            return self.finalize(
                proposal,
                scope_hash,
                false,
                STATUS_REJECTED_FALSIFIED_METRICS,
                recomputed_delta_fp,
                [0u8; 32],
                false,
            );
        }

        // MG-4 e MG-5: hashes canônicos dos pesos e vínculo ao predecessor ativo.
        let (Some(computed_hash_before), Some(computed_hash_after)) = (
            compute_weights_hash_fp(&proposal.weights_before),
            compute_weights_hash_fp(&proposal.weights_after),
        ) else {
            return self.finalize(
                proposal,
                scope_hash,
                false,
                STATUS_REJECTED_INVALID_METRICS,
                recomputed_delta_fp,
                [0u8; 32],
                false,
            );
        };

        if proposal.model_hash_before == [0u8; 32] {
            return self.finalize(
                proposal,
                scope_hash,
                false,
                STATUS_REJECTED_STALE_PREDECESSOR,
                recomputed_delta_fp,
                computed_hash_after,
                false,
            );
        }

        if self.superseded_hashes.contains(&proposal.model_hash_before) {
            return self.finalize(
                proposal,
                scope_hash,
                false,
                STATUS_REJECTED_APPROVAL_REPLAY,
                recomputed_delta_fp,
                computed_hash_after,
                false,
            );
        }

        let transition_key = compute_transition_key(&computed_hash_before, &computed_hash_after);
        if computed_hash_before != computed_hash_after
            && self.approved_transitions.contains(&transition_key)
        {
            return self.finalize(
                proposal,
                scope_hash,
                false,
                STATUS_REJECTED_APPROVAL_REPLAY,
                recomputed_delta_fp,
                computed_hash_after,
                false,
            );
        }

        if proposal.model_hash_before != computed_hash_before {
            return self.finalize(
                proposal,
                scope_hash,
                false,
                STATUS_REJECTED_STALE_PREDECESSOR,
                recomputed_delta_fp,
                computed_hash_after,
                false,
            );
        }

        if self.active_model_hash != [0u8; 32]
            && self.active_model_hash != proposal.model_hash_before
        {
            return self.finalize(
                proposal,
                scope_hash,
                false,
                STATUS_REJECTED_STALE_PREDECESSOR,
                recomputed_delta_fp,
                computed_hash_after,
                false,
            );
        }

        // MG-3: contenção individual e cumulativa.
        if recomputed_delta_fp > self.policy.max_delta_norm_fp {
            return self.finalize(
                proposal,
                scope_hash,
                false,
                STATUS_REJECTED_DELTA_NORM_VIOLATION,
                recomputed_delta_fp,
                computed_hash_after,
                false,
            );
        }

        if proposal.budget_ratio_fp > self.policy.max_budget_ratio_fp {
            return self.finalize(
                proposal,
                scope_hash,
                false,
                STATUS_REJECTED_BUDGET_EXHAUSTED,
                recomputed_delta_fp,
                computed_hash_after,
                false,
            );
        }

        if proposal.forgetting_estimate_fp > self.policy.max_forgetting_tolerance_fp {
            return self.finalize(
                proposal,
                scope_hash,
                false,
                STATUS_REJECTED_CATASTROPHIC_FORGETTING_RISK,
                recomputed_delta_fp,
                computed_hash_after,
                false,
            );
        }

        let Some(next_cumulative) = self
            .cumulative_delta_norm_fp
            .checked_add(recomputed_delta_fp)
        else {
            return self.finalize(
                proposal,
                scope_hash,
                false,
                STATUS_REJECTED_CUMULATIVE_BUDGET_EXCEEDED,
                recomputed_delta_fp,
                computed_hash_after,
                false,
            );
        };

        if next_cumulative > self.policy.max_cumulative_delta_norm_fp {
            return self.finalize(
                proposal,
                scope_hash,
                false,
                STATUS_REJECTED_CUMULATIVE_BUDGET_EXCEEDED,
                recomputed_delta_fp,
                computed_hash_after,
                false,
            );
        }

        self.finalize(
            proposal,
            scope_hash,
            true,
            STATUS_AUTHORIZED_FOR_INTEGRATION,
            recomputed_delta_fp,
            computed_hash_after,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize(
        &mut self,
        proposal: &SignedTransitionProposal,
        scope_hash: [u8; 32],
        approved: bool,
        status_code: u8,
        recomputed_delta_norm_fp: u64,
        model_hash_after: [u8; 32],
        record_proposal_id: bool,
    ) -> FixedPointDecision {
        let sequence = self.ledger.len() as u64;
        let cumulative_after = if approved {
            self.cumulative_delta_norm_fp
                .saturating_add(recomputed_delta_norm_fp)
        } else {
            self.cumulative_delta_norm_fp
        };

        let proof_hash = compute_proof_hash_fp(
            sequence,
            &proposal.proposal_id,
            &scope_hash,
            &self.active_model_hash,
            &model_hash_after,
            recomputed_delta_norm_fp,
            cumulative_after,
            approved,
            status_code,
        );

        if approved {
            self.cumulative_delta_norm_fp = cumulative_after;
            if proposal.model_hash_before != model_hash_after {
                self.superseded_hashes.insert(proposal.model_hash_before);
                let tk = compute_transition_key(&proposal.model_hash_before, &model_hash_after);
                self.approved_transitions.insert(tk);
            }
            self.active_model_hash = model_hash_after;
            self.active_model_id = proposal.model_id_after;
        }

        if record_proposal_id {
            self.consumed_proposals.insert(proposal.proposal_id);
        }

        let decision_hash_after = if approved {
            model_hash_after
        } else {
            self.active_model_hash
        };

        self.ledger.push(FixedPointLedgerEntry {
            sequence,
            proposal_id: proposal.proposal_id,
            scope_hash,
            model_hash_before: proposal.model_hash_before,
            model_hash_after,
            recomputed_delta_norm_fp,
            approved,
            status_code,
            proof_hash,
        });

        FixedPointDecision {
            approved,
            status_code,
            recomputed_delta_norm_fp,
            model_hash_after: decision_hash_after,
            proof_hash,
            sequence,
            ledger_recorded: true,
        }
    }
}
