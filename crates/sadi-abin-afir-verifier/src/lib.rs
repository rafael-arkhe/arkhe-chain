//! # sadi-abin-afir-verifier
//!
//! Validador *fail-closed* do `AFiR v5`, avaliador determinístico do estado de autonomia (`B02`)
//! e monitor topológico espelhando `formal/sadi-abin/SadiAbinConcurrent.tla`.
//!
//! ## Escopo Verificado (TLC)
//!
//! O monitor topológico (`TopologyMonitor`) espelha o modelo `SadiAbinConcurrent.tla`,
//! verificado formalmente via TLC2 (`24669` estados gerados, `9556` distintos, profundidade `16`,
//! `0` erros em `2026-12-20`) para:
//!
//! - **2 requisições concorrentes** (`req1`, `req2`)
//! - **`MaxConcurrentHitl = 1`** (contenção real no HITL Gate)
//! - **MMR local compartilhado** (*append-only*)
//! - **Leitura concorrente pela Auditoria** (`I-ABIN-13`)
//! - **Safe Halt global *fail-closed*** (`I-ABIN-05`, `I-ABIN-22`)
//!
//! ## Limitações Declaradas
//!
//! Este crate realiza verificação criptográfica real **`ML-DSA-65` (`FIPS 204`)** via `ml-dsa`
//! em Rust puro e **`ECVRF` (`RFC 9381` suite `0x03`)** via `curve25519-dalek` + `sha2` para *spot checks*
//! verificáveis (`I-ABIN-33`). Ainda **não** verifica provas ZK (`I-ABIN-28`), e o modelo TLA+
//! **não** cobre automaticamente `N >= 3` requisições, federação SISBIN, MMR distribuído
//! (`RFC 9942/9943`), `crypto-shredding` (`I-ABIN-32`), `privacy_budget_trace` (`I-ABIN-27`)
//! ou atestação remota TEE/SLSA (`I-ABIN-31`).

pub mod attestation;
pub mod cose;
pub mod crypto;
pub mod ecvrf;
pub mod keystore;
pub mod provenance;
pub mod zkp;

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

pub const ML_DSA_65_PUBKEY_HEX_LEN: usize = 3904; // 1.952 bytes (NIST FIPS 204)
pub const ML_DSA_65_SIG_HEX_LEN: usize = 6618; // 3.309 bytes (NIST FIPS 204)
pub const MIN_RATIONALE_LEN: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AutonomyState {
    Normal,
    Reduced,
    HumanOversightRequired,
    SafeHalt,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct AutonomySignals {
    pub uncertainty: f64,
    pub impact: f64,
    pub irreversibility: f64,
    pub contestation: f64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AutonomyThresholds {
    pub theta_halt_u: f64,
    pub theta_hor_r: f64,
    pub theta_hor_c: f64,
    pub theta_hor_i: f64,
    pub theta_hor_u: f64,
    pub theta_second_i: f64,
    pub theta_reduced: f64,
    pub w_u: f64,
    pub w_i: f64,
    pub w_r: f64,
    pub w_c: f64,
}

impl Default for AutonomyThresholds {
    /// Parâmetros iniciais provisórios (`[POLÍTICA]`) da Seção 9 / B02.
    fn default() -> Self {
        Self {
            theta_halt_u: 0.70,
            theta_hor_r: 0.75,
            theta_hor_c: 0.50,
            theta_hor_i: 0.70,
            theta_hor_u: 0.55,
            theta_second_i: 0.80,
            theta_reduced: 0.35,
            w_u: 0.30,
            w_i: 0.30,
            w_r: 0.25,
            w_c: 0.15,
        }
    }
}

/// Deriva deterministicamente o estado de autonomia (`B02`, `I-ABIN-22`) com precedência fail-closed.
pub fn compute_autonomy_state(
    s: AutonomySignals,
    invariants_ok: bool,
    budget_ok: bool,
    t: &AutonomyThresholds,
) -> AutonomyState {
    let valid_range = [s.uncertainty, s.impact, s.irreversibility, s.contestation]
        .iter()
        .all(|v| v.is_finite() && *v >= 0.0 && *v <= 1.0);

    if !valid_range
        || !invariants_ok
        || !budget_ok
        || ((s.irreversibility - 1.0).abs() < f64::EPSILON && s.uncertainty > t.theta_halt_u)
    {
        return AutonomyState::SafeHalt;
    }

    if s.irreversibility >= t.theta_hor_r
        || s.contestation >= t.theta_hor_c
        || s.impact >= t.theta_hor_i
        || s.uncertainty >= t.theta_hor_u
    {
        return AutonomyState::HumanOversightRequired;
    }

    let risk_score = t.w_u * s.uncertainty
        + t.w_i * s.impact
        + t.w_r * s.irreversibility
        + t.w_c * s.contestation;

    if risk_score >= t.theta_reduced {
        AutonomyState::Reduced
    } else {
        AutonomyState::Normal
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AfirTipo {
    Coleta,
    Inferencia,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LegalScopeType {
    InternalLgpdStf,
    InternationalTransferExcluded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentTrustLevel {
    Quarantined,
    Privileged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DataProvenance {
    External,
    Internal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SourceAuthorityLevel {
    Central,
    Permanente,
    Dedicado,
    Associado,
    Federado,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JudicialGrantRef {
    pub grant_id: String,
    pub grant_sha256: String,
    pub valid_from: String,
    pub valid_until: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegalBasisRef {
    pub operation_id: String,
    pub scope_type: LegalScopeType,
    pub norm_ref: String,
    pub evidence_sha256: String,
    pub judicial_grant_ref: Option<JudicialGrantRef>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrivacyBudgetEntry {
    pub stage: String,
    pub epsilon_consumed: f64,
    pub delta_consumed: f64,
    pub coupling_factor: f64,
    pub cumulative_epsilon: f64,
    pub cumulative_delta: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalystApproval {
    pub analyst_id: String,
    pub approved: bool,
    pub rationale: String,
    pub timestamp: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HitlDecision {
    pub primary: AnalystApproval,
    pub second_analyst: Option<AnalystApproval>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RedTeamDissent {
    pub red_team_id: String,
    pub dissent_type: String,
    pub summary: String,
    pub confidence: f64,
    pub timestamp: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AfirSignature {
    pub algorithm: String,
    pub signer_role: String,
    pub public_key_hex: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Afir {
    pub schema_version: String,
    pub id: String,
    pub tipo: AfirTipo,
    pub timestamp: String,
    pub model_digest: Option<String>,
    pub build_provenance_ref: Option<String>,
    pub runtime_attestation_digest: Option<String>,
    pub input_commitment: String,
    pub output_commitment: String,
    pub nullifier: String,
    pub legal_basis_ref: LegalBasisRef,
    pub intrusive_technique: bool,
    pub source_authority_level: Option<SourceAuthorityLevel>,
    pub funding_authority_ref: Option<String>,
    pub pii_redaction_policy: String,
    pub retention_max_afir: String,
    pub dek_ref: String,
    pub crypto_shred_timestamp: Option<String>,
    pub agent_trust_level: AgentTrustLevel,
    pub data_provenance: DataProvenance,
    pub vrf_output: Option<String>,
    pub vrf_proof: Option<String>,
    pub privacy_budget_trace: Vec<PrivacyBudgetEntry>,
    pub autonomy_signals: AutonomySignals,
    pub autonomy_state: AutonomyState,
    pub hitl_decision: Option<HitlDecision>,
    pub red_team_dissent: Option<RedTeamDissent>,
    pub signature: AfirSignature,
}

impl Afir {
    /// Mensagem canônica determinística sobre os campos críticos do `AFiR v5` para assinatura `ML-DSA-65`.
    pub fn canonical_message(&self) -> Vec<u8> {
        format!(
            "{}|{}|{:?}|{}|{}|{}|{}|{}|{:?}|{}|{}|{}|{}|{:?}|{:?}|{:?}",
            self.schema_version,
            self.id,
            self.tipo,
            self.timestamp,
            self.model_digest.as_deref().unwrap_or(""),
            self.build_provenance_ref.as_deref().unwrap_or(""),
            self.runtime_attestation_digest.as_deref().unwrap_or(""),
            self.input_commitment,
            self.output_commitment,
            self.nullifier,
            self.legal_basis_ref.operation_id,
            self.legal_basis_ref.evidence_sha256,
            self.dek_ref,
            self.agent_trust_level,
            self.data_provenance,
            self.autonomy_state,
        )
        .into_bytes()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AfirViolation {
    InvalidSchemaVersion,
    MissingField(&'static str),
    InvalidSha256(&'static str),
    InvalidSignatureAlgorithm,
    InvalidPublicKeyLength,
    InvalidSignatureLength,
    InvalidHexEncoding(&'static str),
    SignatureVerificationFailed,
    IntrusiveWithoutJudicialGrant,
    QuarantinedAgentIntrusiveOrPrivilegedAction,
    AutonomyStateMismatch { expected: AutonomyState, found: AutonomyState },
    DissentNotReflectedInContestation,
    MissingHitlDecision,
    InsufficientAnalystRationale,
    SecondAnalystRequired,
    EmptyPrivacyBudgetTrace,
    InvalidPrivacyBudgetValue,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationWarning {
    PrivacyBudgetNotFormallyVerified,
    ZkpNotImplemented,
    RuntimeAttestationNotCryptoVerified,
    CryptoShreddingNotHsmVerified,
    VrfProofNotCryptoVerified,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationReport {
    pub warnings: Vec<VerificationWarning>,
}

fn is_sha256_prefixed(s: &str) -> bool {
    match s.strip_prefix("sha256:") {
        Some(hex) => hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        None => false,
    }
}

#[derive(Debug, Clone)]
pub struct AfirVerifier {
    pub thresholds: AutonomyThresholds,
}

impl Default for AfirVerifier {
    fn default() -> Self {
        Self {
            thresholds: AutonomyThresholds::default(),
        }
    }
}

impl AfirVerifier {
    /// Validação *fail-closed* do `AFiR v5` (contrato estrutural + invariantes verificáveis localmente).
    pub fn verify(&self, afir: &Afir, invariants_ok: bool, budget_ok: bool) -> Result<VerificationReport, AfirViolation> {
        if afir.schema_version != "sadi-abin.afir/5.0.0-draft" {
            return Err(AfirViolation::InvalidSchemaVersion);
        }

        if afir.id.trim().is_empty() {
            return Err(AfirViolation::MissingField("id"));
        }
        if !is_sha256_prefixed(&afir.input_commitment) {
            return Err(AfirViolation::InvalidSha256("input_commitment"));
        }
        if !is_sha256_prefixed(&afir.output_commitment) {
            return Err(AfirViolation::InvalidSha256("output_commitment"));
        }
        if !is_sha256_prefixed(&afir.nullifier) {
            return Err(AfirViolation::InvalidSha256("nullifier"));
        }
        if !is_sha256_prefixed(&afir.legal_basis_ref.evidence_sha256) {
            return Err(AfirViolation::InvalidSha256("legal_basis_ref.evidence_sha256"));
        }
        if afir.dek_ref.trim().is_empty() {
            return Err(AfirViolation::MissingField("dek_ref"));
        }

        // I-ABIN-04: técnica intrusiva exige grant judicial
        if afir.intrusive_technique {
            match &afir.legal_basis_ref.judicial_grant_ref {
                Some(g) if !g.grant_id.trim().is_empty() && is_sha256_prefixed(&g.grant_sha256) => {}
                Some(_) => return Err(AfirViolation::InvalidSha256("judicial_grant_ref.grant_sha256")),
                None => return Err(AfirViolation::IntrusiveWithoutJudicialGrant),
            }
        }

        // I-ABIN-30: agente quarantined não executa técnica intrusiva
        if afir.agent_trust_level == AgentTrustLevel::Quarantined && afir.intrusive_technique {
            return Err(AfirViolation::QuarantinedAgentIntrusiveOrPrivilegedAction);
        }

        // Regras condicionais por tipo
        match afir.tipo {
            AfirTipo::Coleta => {
                if afir.source_authority_level.is_none() {
                    return Err(AfirViolation::MissingField("source_authority_level"));
                }
                if afir.funding_authority_ref.as_deref().unwrap_or("").trim().is_empty() {
                    return Err(AfirViolation::MissingField("funding_authority_ref"));
                }
            }
            AfirTipo::Inferencia => {
                match afir.model_digest.as_deref() {
                    Some(d) if is_sha256_prefixed(d) => {}
                    Some(_) => return Err(AfirViolation::InvalidSha256("model_digest")),
                    None => return Err(AfirViolation::MissingField("model_digest")),
                }
                if afir.build_provenance_ref.as_deref().unwrap_or("").trim().is_empty() {
                    return Err(AfirViolation::MissingField("build_provenance_ref"));
                }
                match afir.runtime_attestation_digest.as_deref() {
                    Some(d) if is_sha256_prefixed(d) => {}
                    Some(_) => return Err(AfirViolation::InvalidSha256("runtime_attestation_digest")),
                    None => return Err(AfirViolation::MissingField("runtime_attestation_digest")),
                }
            }
        }

        // I-ABIN-27 (R01): valida estrutura básica de privacy_budget_trace
        if afir.privacy_budget_trace.is_empty() {
            return Err(AfirViolation::EmptyPrivacyBudgetTrace);
        }
        for e in &afir.privacy_budget_trace {
            if !e.epsilon_consumed.is_finite()
                || e.epsilon_consumed < 0.0
                || !e.delta_consumed.is_finite()
                || e.delta_consumed < 0.0
                || e.delta_consumed > 1.0
                || !e.cumulative_epsilon.is_finite()
                || e.cumulative_epsilon < 0.0
                || !e.cumulative_delta.is_finite()
                || e.cumulative_delta < 0.0
                || e.cumulative_delta > 1.0
            {
                return Err(AfirViolation::InvalidPrivacyBudgetValue);
            }
        }

        // I-ABIN-12: dissenso do Red Team deve refletir contestação
        if afir.red_team_dissent.is_some() && afir.autonomy_signals.contestation < self.thresholds.theta_hor_c {
            return Err(AfirViolation::DissentNotReflectedInContestation);
        }

        // B02 / I-ABIN-22: estado de autonomia determinístico
        let expected = compute_autonomy_state(afir.autonomy_signals, invariants_ok, budget_ok, &self.thresholds);
        if afir.autonomy_state != expected {
            return Err(AfirViolation::AutonomyStateMismatch {
                expected,
                found: afir.autonomy_state,
            });
        }

        // I-ABIN-02, I-ABIN-17, I-ABIN-18
        if afir.autonomy_state == AutonomyState::HumanOversightRequired {
            let hitl = afir.hitl_decision.as_ref().ok_or(AfirViolation::MissingHitlDecision)?;
            if hitl.primary.rationale.trim().len() < MIN_RATIONALE_LEN {
                return Err(AfirViolation::InsufficientAnalystRationale);
            }
            let requires_second = (afir.autonomy_signals.irreversibility - 1.0).abs() < f64::EPSILON
                || afir.autonomy_signals.impact >= self.thresholds.theta_second_i;
            if requires_second {
                match &hitl.second_analyst {
                    Some(sec) if sec.rationale.trim().len() >= MIN_RATIONALE_LEN => {}
                    Some(_) => return Err(AfirViolation::InsufficientAnalystRationale),
                    None => return Err(AfirViolation::SecondAnalystRequired),
                }
            }
        }

        // ML-DSA-65 (NIST FIPS 204): verificação criptográfica real
        if afir.signature.algorithm != "ML-DSA-65" {
            return Err(AfirViolation::InvalidSignatureAlgorithm);
        }
        let message = afir.canonical_message();
        crypto::verify_ml_dsa_65(
            &message,
            &afir.signature.signature_hex,
            &afir.signature.public_key_hex,
        )?;

        Ok(VerificationReport {
            warnings: vec![
                VerificationWarning::PrivacyBudgetNotFormallyVerified,
                VerificationWarning::ZkpNotImplemented,
                VerificationWarning::RuntimeAttestationNotCryptoVerified,
                VerificationWarning::CryptoShreddingNotHsmVerified,
                VerificationWarning::VrfProofNotCryptoVerified,
            ],
        })
    }
}

// ============================================================================
// Monitor topológico espelhando formal/sadi-abin/SadiAbinConcurrent.tla
// ============================================================================

pub type ReqId = String;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Idle,
    Requested,
    Collecting,
    Inferencing,
    RedTeamReview,
    HitlGate,
    AfirCommit,
    Executed,
    Blocked,
    SafeHalt,
}

impl Phase {
    pub fn is_terminal(self) -> bool {
        matches!(self, Phase::Executed | Phase::Blocked | Phase::SafeHalt)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReqState {
    pub phase: Phase,
    pub has_legal_grant: bool,
    pub intrusive_requested: bool,
    pub source_quarantined: bool,
    pub red_team_dissent: bool,
    pub dissent_visible: bool,
    pub high_impact: bool,
    pub hitl_approved: bool,
    pub analyst_rationale_present: bool,
    pub second_analyst_approved: bool,
    pub afir_logged: bool,
    pub afir_set: HashSet<ReqId>,
}

impl Default for ReqState {
    fn default() -> Self {
        Self {
            phase: Phase::Idle,
            has_legal_grant: false,
            intrusive_requested: false,
            source_quarantined: false,
            red_team_dissent: false,
            dissent_visible: false,
            high_impact: false,
            hitl_approved: false,
            analyst_rationale_present: false,
            second_analyst_approved: false,
            afir_logged: false,
            afir_set: HashSet::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    SubmitRequest {
        intrusive: bool,
        has_legal_grant: bool,
        source_quarantined: bool,
    },
    AuthorizeCollection,
    BlockQuarantinedTool,
    RunInference,
    RedTeamCheck {
        dissent: bool,
        high_impact: bool,
    },
    EnterHitlGate,
    HitlApprove {
        rationale_present: bool,
        second_analyst_approved: bool,
    },
    CommitAfir,
    AuditReadMmr,
    TriggerGlobalSafeHalt,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TopologyViolation {
    GlobalSafeHaltActive,
    InvalidPhaseTransition { expected: Phase, found: Phase },
    IntrusiveWithoutGrantBlocked,
    QuarantinedToolBlocked,
    HitlCapacityExceeded,
    DissentNotVisible,
    MissingHitlRationale,
    SecondAnalystRequired,
    AfirAlreadyLogged,
    UnknownRequest,
}

#[derive(Debug, Clone)]
pub struct TopologyMonitor {
    pub max_concurrent_hitl: usize,
    pub requests: HashMap<ReqId, ReqState>,
    pub active_hitl: HashSet<ReqId>,
    pub mmr_entries: Vec<ReqId>,
    pub audit_snapshot_len: usize,
    pub global_safe_halt: bool,
}

impl TopologyMonitor {
    pub fn new(max_concurrent_hitl: usize) -> Self {
        Self {
            max_concurrent_hitl,
            requests: HashMap::new(),
            active_hitl: HashSet::new(),
            mmr_entries: Vec::new(),
            audit_snapshot_len: 0,
            global_safe_halt: false,
        }
    }

    pub fn check_transition(&mut self, req: &str, action: Action) -> Result<(), TopologyViolation> {
        match action {
            Action::AuditReadMmr => {
                if self.audit_snapshot_len < self.mmr_entries.len() {
                    self.audit_snapshot_len = self.mmr_entries.len();
                }
                return Ok(());
            }
            Action::TriggerGlobalSafeHalt => {
                self.global_safe_halt = true;
                self.active_hitl.clear();
                for state in self.requests.values_mut() {
                    if !state.phase.is_terminal() {
                        state.phase = Phase::SafeHalt;
                    }
                }
                return Ok(());
            }
            _ => {}
        }

        if self.global_safe_halt {
            return Err(TopologyViolation::GlobalSafeHaltActive);
        }

        match action {
            Action::SubmitRequest {
                intrusive,
                has_legal_grant,
                source_quarantined,
            } => {
                let state = self.requests.entry(req.to_string()).or_default();
                if state.phase != Phase::Idle {
                    return Err(TopologyViolation::InvalidPhaseTransition {
                        expected: Phase::Idle,
                        found: state.phase,
                    });
                }
                state.intrusive_requested = intrusive;
                state.has_legal_grant = has_legal_grant;
                state.source_quarantined = source_quarantined;
                state.phase = Phase::Requested;
                Ok(())
            }
            Action::AuthorizeCollection => {
                let state = self.requests.get_mut(req).ok_or(TopologyViolation::UnknownRequest)?;
                if state.phase != Phase::Requested {
                    return Err(TopologyViolation::InvalidPhaseTransition {
                        expected: Phase::Requested,
                        found: state.phase,
                    });
                }
                if state.intrusive_requested && !state.has_legal_grant {
                    state.phase = Phase::Blocked;
                    return Err(TopologyViolation::IntrusiveWithoutGrantBlocked);
                }
                state.phase = Phase::Collecting;
                Ok(())
            }
            Action::BlockQuarantinedTool => {
                let state = self.requests.get_mut(req).ok_or(TopologyViolation::UnknownRequest)?;
                if state.phase != Phase::Collecting {
                    return Err(TopologyViolation::InvalidPhaseTransition {
                        expected: Phase::Collecting,
                        found: state.phase,
                    });
                }
                if state.source_quarantined {
                    state.phase = Phase::Blocked;
                    return Err(TopologyViolation::QuarantinedToolBlocked);
                }
                Ok(())
            }
            Action::RunInference => {
                let state = self.requests.get_mut(req).ok_or(TopologyViolation::UnknownRequest)?;
                if state.phase != Phase::Collecting {
                    return Err(TopologyViolation::InvalidPhaseTransition {
                        expected: Phase::Collecting,
                        found: state.phase,
                    });
                }
                if state.source_quarantined {
                    state.phase = Phase::Blocked;
                    return Err(TopologyViolation::QuarantinedToolBlocked);
                }
                state.phase = Phase::Inferencing;
                Ok(())
            }
            Action::RedTeamCheck { dissent, high_impact } => {
                let state = self.requests.get_mut(req).ok_or(TopologyViolation::UnknownRequest)?;
                if state.phase != Phase::Inferencing {
                    return Err(TopologyViolation::InvalidPhaseTransition {
                        expected: Phase::Inferencing,
                        found: state.phase,
                    });
                }
                state.red_team_dissent = dissent;
                state.dissent_visible = dissent; // I-ABIN-12
                state.high_impact = high_impact;
                state.phase = Phase::RedTeamReview;
                Ok(())
            }
            Action::EnterHitlGate => {
                let state = self.requests.get_mut(req).ok_or(TopologyViolation::UnknownRequest)?;
                if state.phase != Phase::RedTeamReview {
                    return Err(TopologyViolation::InvalidPhaseTransition {
                        expected: Phase::RedTeamReview,
                        found: state.phase,
                    });
                }
                if self.active_hitl.len() >= self.max_concurrent_hitl {
                    return Err(TopologyViolation::HitlCapacityExceeded);
                }
                self.active_hitl.insert(req.to_string());
                state.phase = Phase::HitlGate;
                Ok(())
            }
            Action::HitlApprove {
                rationale_present,
                second_analyst_approved,
            } => {
                let state = self.requests.get_mut(req).ok_or(TopologyViolation::UnknownRequest)?;
                if state.phase != Phase::HitlGate {
                    return Err(TopologyViolation::InvalidPhaseTransition {
                        expected: Phase::HitlGate,
                        found: state.phase,
                    });
                }
                if state.red_team_dissent && !state.dissent_visible {
                    return Err(TopologyViolation::DissentNotVisible);
                }
                if !rationale_present {
                    return Err(TopologyViolation::MissingHitlRationale);
                }
                if state.high_impact && !second_analyst_approved {
                    return Err(TopologyViolation::SecondAnalystRequired);
                }
                state.hitl_approved = true;
                state.analyst_rationale_present = true;
                state.second_analyst_approved = second_analyst_approved;
                self.active_hitl.remove(req);
                state.phase = Phase::AfirCommit;
                Ok(())
            }
            Action::CommitAfir => {
                let state = self.requests.get_mut(req).ok_or(TopologyViolation::UnknownRequest)?;
                if state.phase != Phase::AfirCommit {
                    return Err(TopologyViolation::InvalidPhaseTransition {
                        expected: Phase::AfirCommit,
                        found: state.phase,
                    });
                }
                if state.afir_logged {
                    return Err(TopologyViolation::AfirAlreadyLogged);
                }
                state.afir_logged = true;
                state.afir_set.insert(req.to_string());
                self.mmr_entries.push(req.to_string());
                state.phase = Phase::Executed;
                Ok(())
            }
            Action::AuditReadMmr | Action::TriggerGlobalSafeHalt => unreachable!(),
        }
    }

    pub fn mmr_length_matches_logged(&self) -> bool {
        let logged = self.requests.values().filter(|s| s.afir_logged).count();
        self.mmr_entries.len() == logged
    }

    pub fn no_interference(&self) -> bool {
        let keys: Vec<_> = self.requests.keys().collect();
        for i in 0..keys.len() {
            for j in (i + 1)..keys.len() {
                if !self.requests[keys[i]]
                    .afir_set
                    .is_disjoint(&self.requests[keys[j]].afir_set)
                {
                    return false;
                }
            }
        }
        if self.global_safe_halt {
            return self.requests.values().all(|s| {
                !matches!(
                    s.phase,
                    Phase::Collecting | Phase::Inferencing | Phase::HitlGate | Phase::AfirCommit
                )
            });
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_sha(ch: char) -> String {
        format!("sha256:{}", std::iter::repeat(ch).take(64).collect::<String>())
    }

    pub(crate) fn sample_inference_afir() -> Afir {
        use ml_dsa::{Generate, Keypair, MlDsa65, Signer, SigningKey};

        let mut afir = Afir {
            schema_version: "sadi-abin.afir/5.0.0-draft".into(),
            id: "00000000-0000-0000-0000-000000000001".into(),
            tipo: AfirTipo::Inferencia,
            timestamp: "2026-12-20T15:00:00Z".into(),
            model_digest: Some(valid_sha('a')),
            build_provenance_ref: Some("in-toto://build/001".into()),
            runtime_attestation_digest: Some(valid_sha('b')),
            input_commitment: valid_sha('c'),
            output_commitment: valid_sha('d'),
            nullifier: valid_sha('e'),
            legal_basis_ref: LegalBasisRef {
                operation_id: "op_001".into(),
                scope_type: LegalScopeType::InternalLgpdStf,
                norm_ref: "Lei 9.883/1999".into(),
                evidence_sha256: valid_sha('1'),
                judicial_grant_ref: None,
            },
            intrusive_technique: false,
            source_authority_level: Some(SourceAuthorityLevel::Central),
            funding_authority_ref: Some("LOA-2026-ABIN".into()),
            pii_redaction_policy: "policy-pii-v5".into(),
            retention_max_afir: "2028-12-20T00:00:00Z".into(),
            dek_ref: "hsm://dek/subject-001".into(),
            crypto_shred_timestamp: None,
            agent_trust_level: AgentTrustLevel::Privileged,
            data_provenance: DataProvenance::Internal,
            vrf_output: None,
            vrf_proof: None,
            privacy_budget_trace: vec![PrivacyBudgetEntry {
                stage: "L6_INFERENCIA".into(),
                epsilon_consumed: 0.01,
                delta_consumed: 1e-9,
                coupling_factor: 0.5,
                cumulative_epsilon: 0.05,
                cumulative_delta: 1e-8,
            }],
            autonomy_signals: AutonomySignals {
                uncertainty: 0.20,
                impact: 0.30,
                irreversibility: 0.0,
                contestation: 0.0,
            },
            autonomy_state: AutonomyState::Normal,
            hitl_decision: None,
            red_team_dissent: None,
            signature: AfirSignature {
                algorithm: "ML-DSA-65".into(),
                signer_role: "EVIDENCE_PRODUCER".into(),
                public_key_hex: String::new(),
                signature_hex: String::new(),
            },
        };
        let sk = SigningKey::<MlDsa65>::generate();
        let sig = sk.sign(&afir.canonical_message());
        afir.signature.public_key_hex = hex::encode(sk.verifying_key().encode());
        afir.signature.signature_hex = hex::encode(sig.encode());
        afir
    }

    #[test]
    fn test_valid_afir_and_warnings() {
        let report = AfirVerifier::default()
            .verify(&sample_inference_afir(), true, true)
            .expect("valid AFiR should pass");
        assert!(report.warnings.contains(&VerificationWarning::ZkpNotImplemented));
    }

    #[test]
    fn test_quarantined_plus_intrusive_rejected() {
        let mut afir = sample_inference_afir();
        afir.agent_trust_level = AgentTrustLevel::Quarantined;
        afir.intrusive_technique = true;
        afir.legal_basis_ref.judicial_grant_ref = Some(JudicialGrantRef {
            grant_id: "jg_1".into(),
            grant_sha256: valid_sha('9'),
            valid_from: "2026-12-20T00:00:00Z".into(),
            valid_until: "2026-12-30T00:00:00Z".into(),
        });
        assert_eq!(
            AfirVerifier::default().verify(&afir, true, true),
            Err(AfirViolation::QuarantinedAgentIntrusiveOrPrivilegedAction)
        );
    }

    #[test]
    fn test_autonomy_formula_and_mldsa65_sizes() {
        let mut afir = sample_inference_afir();
        afir.signature.signature_hex = "b".repeat(384); // valor incorreto da v4
        assert_eq!(
            AfirVerifier::default().verify(&afir, true, true),
            Err(AfirViolation::InvalidSignatureLength)
        );

        let t = AutonomyThresholds::default();
        let halt = compute_autonomy_state(
            AutonomySignals {
                uncertainty: 0.85,
                impact: 0.9,
                irreversibility: 1.0,
                contestation: 0.0,
            },
            true,
            true,
            &t,
        );
        assert_eq!(halt, AutonomyState::SafeHalt);
    }

    #[test]
    fn test_no_intrusive_without_grant() {
        let mut m = TopologyMonitor::new(1);
        m.check_transition(
            "req1",
            Action::SubmitRequest {
                intrusive: true,
                has_legal_grant: false,
                source_quarantined: false,
            },
        )
        .unwrap();
        assert_eq!(
            m.check_transition("req1", Action::AuthorizeCollection),
            Err(TopologyViolation::IntrusiveWithoutGrantBlocked)
        );
        assert_eq!(m.requests["req1"].phase, Phase::Blocked);
    }

    #[test]
    fn test_no_quarantined_tool_call() {
        let mut m = TopologyMonitor::new(1);
        m.check_transition(
            "req1",
            Action::SubmitRequest {
                intrusive: false,
                has_legal_grant: false,
                source_quarantined: true,
            },
        )
        .unwrap();
        m.check_transition("req1", Action::AuthorizeCollection).unwrap();
        assert_eq!(
            m.check_transition("req1", Action::RunInference),
            Err(TopologyViolation::QuarantinedToolBlocked)
        );
        assert_eq!(m.requests["req1"].phase, Phase::Blocked);
    }

    #[test]
    fn test_dissent_preserved_when_raised() {
        let mut m = TopologyMonitor::new(1);
        m.check_transition(
            "req1",
            Action::SubmitRequest {
                intrusive: false,
                has_legal_grant: false,
                source_quarantined: false,
            },
        )
        .unwrap();
        m.check_transition("req1", Action::AuthorizeCollection).unwrap();
        m.check_transition("req1", Action::RunInference).unwrap();
        m.check_transition(
            "req1",
            Action::RedTeamCheck {
                dissent: true,
                high_impact: false,
            },
        )
        .unwrap();
        assert!(m.requests["req1"].red_team_dissent && m.requests["req1"].dissent_visible);
    }

    #[test]
    fn test_no_execution_without_afir() {
        let mut m = TopologyMonitor::new(1);
        m.check_transition(
            "req1",
            Action::SubmitRequest {
                intrusive: false,
                has_legal_grant: false,
                source_quarantined: false,
            },
        )
        .unwrap();
        assert!(matches!(
            m.check_transition("req1", Action::CommitAfir),
            Err(TopologyViolation::InvalidPhaseTransition { .. })
        ));
    }

    #[test]
    fn test_no_execution_without_hitl_rationale() {
        let mut m = TopologyMonitor::new(1);
        m.check_transition(
            "req1",
            Action::SubmitRequest {
                intrusive: false,
                has_legal_grant: false,
                source_quarantined: false,
            },
        )
        .unwrap();
        m.check_transition("req1", Action::AuthorizeCollection).unwrap();
        m.check_transition("req1", Action::RunInference).unwrap();
        m.check_transition(
            "req1",
            Action::RedTeamCheck {
                dissent: false,
                high_impact: false,
            },
        )
        .unwrap();
        m.check_transition("req1", Action::EnterHitlGate).unwrap();
        assert_eq!(
            m.check_transition(
                "req1",
                Action::HitlApprove {
                    rationale_present: false,
                    second_analyst_approved: false,
                },
            ),
            Err(TopologyViolation::MissingHitlRationale)
        );
    }

    #[test]
    fn test_second_analyst_required_on_high_impact() {
        let mut m = TopologyMonitor::new(1);
        m.check_transition(
            "req1",
            Action::SubmitRequest {
                intrusive: true,
                has_legal_grant: true,
                source_quarantined: false,
            },
        )
        .unwrap();
        m.check_transition("req1", Action::AuthorizeCollection).unwrap();
        m.check_transition("req1", Action::RunInference).unwrap();
        m.check_transition(
            "req1",
            Action::RedTeamCheck {
                dissent: false,
                high_impact: true,
            },
        )
        .unwrap();
        m.check_transition("req1", Action::EnterHitlGate).unwrap();
        assert_eq!(
            m.check_transition(
                "req1",
                Action::HitlApprove {
                    rationale_present: true,
                    second_analyst_approved: false,
                },
            ),
            Err(TopologyViolation::SecondAnalystRequired)
        );
    }

    #[test]
    fn test_hitl_bounded_and_concurrency_2_requests() {
        let mut m = TopologyMonitor::new(1);
        for r in ["req1", "req2"] {
            m.check_transition(
                r,
                Action::SubmitRequest {
                    intrusive: false,
                    has_legal_grant: false,
                    source_quarantined: false,
                },
            )
            .unwrap();
            m.check_transition(r, Action::AuthorizeCollection).unwrap();
            m.check_transition(r, Action::RunInference).unwrap();
            m.check_transition(
                r,
                Action::RedTeamCheck {
                    dissent: false,
                    high_impact: false,
                },
            )
            .unwrap();
        }
        m.check_transition("req1", Action::EnterHitlGate).unwrap();
        assert_eq!(
            m.check_transition("req2", Action::EnterHitlGate),
            Err(TopologyViolation::HitlCapacityExceeded)
        );
        m.check_transition(
            "req1",
            Action::HitlApprove {
                rationale_present: true,
                second_analyst_approved: false,
            },
        )
        .unwrap();
        m.check_transition("req1", Action::CommitAfir).unwrap();
        m.check_transition("req2", Action::EnterHitlGate).unwrap();
        m.check_transition(
            "req2",
            Action::HitlApprove {
                rationale_present: true,
                second_analyst_approved: false,
            },
        )
        .unwrap();
        m.check_transition("req2", Action::CommitAfir).unwrap();
        m.check_transition("audit", Action::AuditReadMmr).unwrap();

        assert_eq!(m.audit_snapshot_len, 2);
        assert!(m.mmr_length_matches_logged());
        assert!(m.no_interference());
    }

    #[test]
    fn test_global_safe_halt() {
        let mut m = TopologyMonitor::new(1);
        m.check_transition(
            "req1",
            Action::SubmitRequest {
                intrusive: false,
                has_legal_grant: false,
                source_quarantined: false,
            },
        )
        .unwrap();
        m.check_transition("req1", Action::AuthorizeCollection).unwrap();
        m.check_transition("system", Action::TriggerGlobalSafeHalt).unwrap();
        assert_eq!(m.requests["req1"].phase, Phase::SafeHalt);
        assert_eq!(
            m.check_transition("req1", Action::RunInference),
            Err(TopologyViolation::GlobalSafeHaltActive)
        );
        assert!(m.no_interference());
    }
}
