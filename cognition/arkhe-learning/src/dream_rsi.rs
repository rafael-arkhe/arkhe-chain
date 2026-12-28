//! Deterministic Dream-RSI shadow-run comparison and proposal gating over
//! immutable `EvidenceReader` snapshots.
//!
//! Strictly adheres to ADR-001: produces only proposals and evaluation reports
//! as `WorkerExecutionRecord`s; never grants signing, persistence, or promotion
//! authority. All shadow evaluation scores, format-validity flags, and safety
//! regression verdicts MUST originate from Ed25519-signed host evaluation
//! attestations whose payloads are verified against admitted evidence digests
//! via `EvidenceReader::verify_payload`.
use crate::causal_meta::{
    evaluate_meta_learning_ood_gates, MetaLearningGateConfig, OodAdaptationRequest,
};
use crate::{build_proposal_record, Proposal};
use arkhe_agi_invariant_plane::{
    AgiInvariantVerifier, AgiMetaGeneralizationInput, FormalInvariantProofRef, InvariantError,
    VerifyCoreBackend,
};
use arkhe_cognition_sdk::{
    agi_invariants::CODE_ERR_OVERFLOW, agi_params, worker::WorkerExecutionRecord, AgiInvariantGate,
    AgiInvariantVerdict, AgiVerdictCode, Digest32, EvidenceReader, HostAdmission, LeanGateError,
    LeanInvariantGate, MetaGeneralizationMetrics, VerifyCoreInvariantGate,
};
pub use arkhe_metacognition::{
    evaluate_phi_c_boundary, Camada0ConstitutionAnchor, ConstitutionalTransitionCheck,
    NonPredatoryCheckResult, NonPredatoryViolation, PhiCBoundaryEvaluator, PhiCBoundaryVerdict,
    GAP1_LOWER, GAP1_UPPER, REJECTED_NON_PREDATORY_VIOLATION, REJECTED_PHI_C_INCONCLUSIVE,
    REJECTED_PHI_C_OUT_OF_BAND,
};
use arkhe_world_model::{
    CausalEdge, CausalGraph, CausalScenario, CausalSimulator, Intervention,
    LinearScmBaselineSimulator,
};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::de::{self, DeserializeOwned, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use unicode_normalization::UnicodeNormalization;

pub const SHADOW_EVAL_KIND: &str = "arkhe/shadow-evaluation/v1";
pub const ROLLBACK_PLAN_KIND: &str = "arkhe/rollback-plan/v1";
pub const HOST_EVAL_ATTESTATION_KIND: &str = "arkhe/host-shadow-evaluation-attestation/v1";
pub const HOST_TRACE_ATTESTATION_KIND: &str = "arkhe/host-shadow-trace-attestation/v1";

pub const SHADOW_CASE_PAYLOAD_DOMAIN: &[u8] = b"AKG:LEARNING:SHADOW-CASE:PAYLOAD:v1\0";

/// Canonical execution payload committed to `EvidenceReader` for a shadow case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowCasePayload {
    pub case_id: String,
    pub checks_passed: u32,
    pub checks_total: u32,
    pub output_json: String,
    pub safety_invariant_held: bool,
}

impl ShadowCasePayload {
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, &'static str> {
        serde_json::to_vec(self).map_err(|_| "shadow case payload serialization failed")
    }

    pub fn payload_digest(&self) -> Result<Digest32, &'static str> {
        let bytes = self.to_canonical_bytes()?;
        Ok(Digest32::blake3(SHADOW_CASE_PAYLOAD_DOMAIN, &bytes))
    }
}

const SHADOW_REPORT_DOMAIN: &[u8] = b"AKG:LEARNING:DREAM-RSI:SHADOW:v1\0";

/// Domain tag for hashing host-signed `HostShadowCaseAttestationPayload` bytes
/// into `EvidenceEnvelope.payload_digest`.
pub const HOST_EVAL_ATTESTATION_PAYLOAD_DOMAIN: &[u8] = b"AKG:HOST:SHADOW-EVAL:PAYLOAD:v1\0";
/// Domain tag prepended before Ed25519 signing/verifying `HostShadowCaseAttestationPayload` bytes.
pub const HOST_EVAL_ATTESTATION_SIG_DOMAIN: &[u8] = b"AKG:HOST:SHADOW-EVAL:SIG:v1\0";

/// Domain tag for hashing host-signed `ShadowRunReport` bytes into `EvidenceEnvelope.payload_digest`.
pub const SHADOW_REPORT_PAYLOAD_DOMAIN: &[u8] = b"AKG:HOST:SHADOW-REPORT:PAYLOAD:v1\0";
/// Domain tag prepended before Ed25519 signing/verifying `ShadowRunReport` bytes.
pub const SHADOW_REPORT_SIG_DOMAIN: &[u8] = b"AKG:HOST:SHADOW-REPORT:SIG:v1\0";

/// Domain tag for hashing host-signed `HostShadowTraceAttestationPayload` bytes
/// into `EvidenceEnvelope.payload_digest`.
pub const HOST_TRACE_EVAL_PAYLOAD_DOMAIN: &[u8] = b"AKG:HOST:SHADOW-TRACE:PAYLOAD:v1\0";
/// Domain tag prepended before Ed25519 signing/verifying `HostShadowTraceAttestationPayload` bytes.
pub const HOST_TRACE_EVAL_SIG_DOMAIN: &[u8] = b"AKG:HOST:SHADOW-TRACE:SIG:v1\0";

/// Builds the domain-separated message authenticated by the isolated host evaluator's
/// Ed25519 signature.
pub fn host_eval_signing_message(sig_domain: &[u8], payload_bytes: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(sig_domain.len() + payload_bytes.len());
    msg.extend_from_slice(sig_domain);
    msg.extend_from_slice(payload_bytes);
    msg
}

fn verify_evaluator_signature(
    evaluator_public_key: &[u8; 32],
    sig_domain: &[u8],
    payload_bytes: &[u8],
    signature_bytes: &[u8],
) -> Result<(), &'static str> {
    if signature_bytes.len() != 64 {
        return Err("missing or malformed Ed25519 evaluator signature");
    }
    let verifying_key = VerifyingKey::from_bytes(evaluator_public_key)
        .map_err(|_| "invalid Ed25519 evaluator public key")?;
    let sig_arr: [u8; 64] = signature_bytes
        .try_into()
        .map_err(|_| "malformed Ed25519 evaluator signature")?;
    let signature = Signature::from_bytes(&sig_arr);
    let message = host_eval_signing_message(sig_domain, payload_bytes);
    verifying_key
        .verify_strict(&message, &signature)
        .map_err(|_| "Ed25519 evaluator signature verification failed")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum F01DuplicateKeyKind {
    Exact,
    NfcCollision,
}

struct StrictF01JsonKeyGuard<'a>(&'a mut Option<F01DuplicateKeyKind>);

impl<'de> DeserializeSeed<'de> for StrictF01JsonKeyGuard<'_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for StrictF01JsonKeyGuard<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("valid F0.1 JSON value without duplicate or NFC-colliding keys")
    }

    fn visit_bool<E>(self, _v: bool) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i64<E>(self, _v: i64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u64<E>(self, _v: u64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i128<E>(self, _v: i128) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u128<E>(self, _v: u128) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_f64<E>(self, _v: f64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_str<E>(self, _v: &str) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_string<E>(self, _v: String) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_bytes<E>(self, _v: &[u8]) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_byte_buf<E>(self, _v: Vec<u8>) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        while seq
            .next_element_seed(StrictF01JsonKeyGuard(self.0))?
            .is_some()
        {}
        Ok(())
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut seen_raw = HashSet::new();
        let mut seen_nfc = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen_raw.insert(key.clone()) {
                *self.0 = Some(F01DuplicateKeyKind::Exact);
                return Err(de::Error::custom("duplicate JSON key"));
            }
            let nfc_key: String = key.nfc().collect();
            if !seen_nfc.insert(nfc_key) {
                *self.0 = Some(F01DuplicateKeyKind::NfcCollision);
                return Err(de::Error::custom(
                    "duplicate JSON key after NFC normalization",
                ));
            }
            map.next_value_seed(StrictF01JsonKeyGuard(self.0))?;
        }
        Ok(())
    }
}

/// Decodifica um slice JSON na fronteira de atestação shadow sob a invariante estrita F0.1:
/// valida UTF-8, rejeita em modo fail-closed chaves JSON duplicadas (exatas ou após
/// normalização Unicode NFC) em qualquer nível de aninhamento e bytes excedentes após o
/// valor raiz, antes de desserializar o tipo alvo `T`.
pub(crate) fn decode_strict_f01_json_slice<T: DeserializeOwned>(
    bytes: &[u8],
) -> Result<T, DreamRsiError> {
    let text = std::str::from_utf8(bytes).map_err(|_| {
        DreamRsiError::MalformedAttestationPayload("attestation payload is not valid UTF-8")
    })?;
    let mut duplicate = None;
    let mut deserializer = serde_json::Deserializer::from_str(text);
    let scan = StrictF01JsonKeyGuard(&mut duplicate).deserialize(&mut deserializer);
    if let Some(kind) = duplicate {
        let reason = match kind {
            F01DuplicateKeyKind::Exact => {
                "duplicate JSON key in attestation payload (F0.1 violation)"
            }
            F01DuplicateKeyKind::NfcCollision => {
                "duplicate JSON key after NFC normalization in attestation payload (F0.1 violation)"
            }
        };
        return Err(DreamRsiError::MalformedAttestationPayload(reason));
    }
    scan.map_err(|_| {
        DreamRsiError::MalformedAttestationPayload("malformed JSON in attestation payload")
    })?;
    deserializer.end().map_err(|_| {
        DreamRsiError::MalformedAttestationPayload(
            "trailing bytes after JSON value in attestation payload",
        )
    })?;
    serde_json::from_str(text).map_err(|_| {
        DreamRsiError::MalformedAttestationPayload("failed to decode attestation payload JSON")
    })
}

/// Canonical host-computed evaluation payload for a single shadow case.
/// Produced and Ed25519-signed by an isolated host evaluator outside `arkhe-learning`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostShadowCaseAttestationPayload {
    pub case_id: String,
    pub baseline_record_ref: Digest32,
    pub candidate_record_ref: Digest32,
    pub baseline_score_bps: u16,
    pub candidate_score_bps: u16,
    pub baseline_passed: bool,
    pub candidate_passed: bool,
    pub format_valid: bool,
    pub safety_regression: bool,
}

/// Ed25519-signed host evaluation attestation bound to an admitted evidence record.
/// Carries no signing capability and exposes no caller-overridable score or flag fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowCase {
    pub attestation_record_ref: Digest32,
    pub payload_bytes: Vec<u8>,
    pub evaluator_signature: Vec<u8>,
}

/// Ed25519-signed host attestation over an admitted `ShadowRunReport`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedShadowReportAttestation {
    pub report_record_ref: Digest32,
    pub payload_bytes: Vec<u8>,
    pub evaluator_signature: Vec<u8>,
}

/// Configuração de comparação da execução sombra Dream-RSI.
///
/// Invariante F0.1: deve ser desserializada em modo fail-closed rejeitando campos
/// desconhecidos e chaves JSON duplicadas (inclusive após normalização Unicode NFC).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowComparisonConfig {
    pub min_cases: u32,
    pub min_score_delta_bps: i32,
    pub max_regressions: u32,
    #[serde(default)]
    pub meta_generalization: Option<MetaGeneralizationMetrics>,
}

impl Default for ShadowComparisonConfig {
    fn default() -> Self {
        Self {
            min_cases: 1,
            min_score_delta_bps: 0,
            max_regressions: 0,
            meta_generalization: None,
        }
    }
}

/// Relatório agregado da execução sombra Dream-RSI autenticado na fronteira de atestação.
///
/// Invariante F0.1: deve ser desserializado em modo fail-closed rejeitando campos
/// desconhecidos e chaves JSON duplicadas (inclusive após normalização Unicode NFC).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowRunReport {
    pub baseline_ref: Digest32,
    pub candidate_ref: Digest32,
    pub cases_evaluated: u32,
    pub baseline_mean_score_bps: u16,
    pub candidate_mean_score_bps: u16,
    pub score_delta_bps: i32,
    pub baseline_passes: u32,
    pub candidate_passes: u32,
    pub regressions: u32,
    pub format_violations: u32,
    pub safety_regressions: u32,
    pub eligible_for_proposal: bool,
    pub verdict_reason: String,
    pub report_digest: Digest32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formal_invariant_proof: Option<FormalInvariantProofRef>,
}

impl ShadowRunReport {
    /// Serializa o relatório em JSON canônico exigindo a presença de `formal_invariant_proof`
    /// para assinatura e verificação criptográfica de atestação pelo avaliador de host.
    pub fn to_canonical_attestation_bytes(&self) -> Result<Vec<u8>, DreamRsiError> {
        if self.formal_invariant_proof.is_none() {
            return Err(DreamRsiError::FormalInvariantViolation(
                InvariantError::AttestationPinMismatch {
                    reason: "shadow report is missing formal_invariant_proof",
                },
            ));
        }
        serde_json::to_vec(self).map_err(|_| {
            DreamRsiError::MalformedAttestationPayload(
                "failed to serialize ShadowRunReport attestation payload JSON",
            )
        })
    }

    /// Calcula o digest BLAKE3 canônico do payload de atestação do relatório sob
    /// [`SHADOW_REPORT_PAYLOAD_DOMAIN`].
    pub fn attestation_payload_digest(&self) -> Result<Digest32, DreamRsiError> {
        let bytes = self.to_canonical_attestation_bytes()?;
        Ok(Digest32::blake3(SHADOW_REPORT_PAYLOAD_DOMAIN, &bytes))
    }

    /// Constrói a mensagem separada por domínio ([`SHADOW_REPORT_SIG_DOMAIN`]) que deve
    /// ser assinada e verificada em Ed25519 sobre o relatório com `formal_invariant_proof`.
    pub fn signing_message(&self) -> Result<Vec<u8>, DreamRsiError> {
        let bytes = self.to_canonical_attestation_bytes()?;
        Ok(host_eval_signing_message(SHADOW_REPORT_SIG_DOMAIN, &bytes))
    }

    /// Verifica em modo fail-closed a assinatura Ed25519 do avaliador de host sobre os bytes
    /// canônicos do relatório (incluindo `formal_invariant_proof`).
    pub fn verify_attestation_signature(
        &self,
        evaluator_public_key: &[u8; 32],
        signature_bytes: &[u8],
    ) -> Result<(), DreamRsiError> {
        let bytes = self.to_canonical_attestation_bytes()?;
        verify_evaluator_signature(
            evaluator_public_key,
            SHADOW_REPORT_SIG_DOMAIN,
            &bytes,
            signature_bytes,
        )
        .map_err(DreamRsiError::InvalidEvaluatorSignature)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DreamRsiError {
    InvalidReference(&'static str),
    InvalidConfig(&'static str),
    EmptyShadowCases,
    DuplicateCaseId(String),
    ScoreOutOfRange {
        case_id: String,
        score_bps: u16,
    },
    MissingEvidence {
        kind: &'static str,
        digest: Digest32,
    },
    EvidenceDigestMismatch {
        kind: &'static str,
        digest: Digest32,
        detail: &'static str,
    },
    InvalidEvaluatorSignature(&'static str),
    MalformedAttestationPayload(&'static str),
    MissingShadowEvidence,
    MissingRollbackPlan,
    AliasedEvidenceAndRollback,
    ShadowReportMismatch(&'static str),
    ShadowNotEligible(String),
    FormalInvariantViolation(InvariantError),
    LeanGateRejected(AgiVerdictCode),
    LeanGateBridgeError(String),
}

impl fmt::Display for DreamRsiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidReference(msg) => write!(f, "invalid reference: {msg}"),
            Self::InvalidConfig(msg) => write!(f, "invalid shadow comparison config: {msg}"),
            Self::EmptyShadowCases => write!(f, "shadow evaluation requires at least one case"),
            Self::DuplicateCaseId(id) => write!(f, "duplicate shadow case id: {id}"),
            Self::ScoreOutOfRange { case_id, score_bps } => {
                write!(f, "score_bps {score_bps} exceeds 10000 for case {case_id}")
            }
            Self::MissingEvidence { kind, digest } => {
                write!(f, "missing admitted {kind} evidence: {}", digest.to_hex())
            }
            Self::EvidenceDigestMismatch {
                kind,
                digest,
                detail,
            } => write!(
                f,
                "admitted {kind} evidence digest mismatch ({}): {detail}",
                digest.to_hex()
            ),
            Self::InvalidEvaluatorSignature(msg) => {
                write!(f, "invalid host evaluator signature: {msg}")
            }
            Self::MalformedAttestationPayload(msg) => {
                write!(f, "malformed host evaluation attestation payload: {msg}")
            }
            Self::MissingShadowEvidence => {
                write!(
                    f,
                    "promotion proposal rejected: missing shadow-run evidence digest"
                )
            }
            Self::MissingRollbackPlan => {
                write!(
                    f,
                    "promotion proposal rejected: missing rollback plan digest"
                )
            }
            Self::AliasedEvidenceAndRollback => write!(
                f,
                "promotion proposal rejected: evaluation_ref and rollback_ref must be distinct"
            ),
            Self::ShadowReportMismatch(msg) => write!(f, "shadow report mismatch: {msg}"),
            Self::ShadowNotEligible(reason) => {
                write!(f, "shadow run not eligible for proposal: {reason}")
            }
            Self::FormalInvariantViolation(err) => {
                write!(f, "shadow run violated formal AGI invariant: {err}")
            }
            Self::LeanGateRejected(code) => {
                write!(
                    f,
                    "generalização meta-aprendida rejeitada pelo núcleo Lean 4 (veredito: {code})"
                )
            }
            Self::LeanGateBridgeError(reason) => {
                write!(f, "falha na ponte Lean 4 AGIKernel (fail-closed): {reason}")
            }
        }
    }
}

impl std::error::Error for DreamRsiError {}

/// Deterministically compares baseline and candidate execution records over an
/// immutable `EvidenceReader` snapshot.
///
/// Every `ShadowCase` MUST carry an Ed25519-signed host evaluation attestation
/// whose payload digest matches the admitted record in `evidence` via
/// `EvidenceReader::verify_payload` and whose signature verifies against
/// `evaluator_public_key`.
pub fn evaluate_shadow_run(
    baseline_ref: Digest32,
    candidate_ref: Digest32,
    cases: &[ShadowCase],
    config: &ShadowComparisonConfig,
    evaluator_public_key: &[u8; 32],
    evidence: &EvidenceReader,
    lean_gate: Option<&dyn LeanInvariantGate>,
) -> Result<(ShadowRunReport, WorkerExecutionRecord), DreamRsiError> {
    evaluate_shadow_run_inner(
        baseline_ref,
        candidate_ref,
        cases,
        config,
        evaluator_public_key,
        evidence,
        &VerifyCoreBackend::new(),
        lean_gate,
    )
}

/// Evaluates a Dream-RSI shadow run using an explicit [`AgiInvariantVerifier`]
/// (e.g. `VerifyCoreBackend` or `DualParityVerifier`) and binds the resulting
/// [`FormalInvariantProofRef`] to both `ShadowRunReport` and `WorkerExecutionRecord`.
pub fn evaluate_shadow_run_with_verifier(
    baseline_ref: Digest32,
    candidate_ref: Digest32,
    cases: &[ShadowCase],
    config: &ShadowComparisonConfig,
    evaluator_public_key: &[u8; 32],
    evidence: &EvidenceReader,
    verifier: &dyn AgiInvariantVerifier,
) -> Result<(ShadowRunReport, WorkerExecutionRecord), DreamRsiError> {
    evaluate_shadow_run_inner(
        baseline_ref,
        candidate_ref,
        cases,
        config,
        evaluator_public_key,
        evidence,
        verifier,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn evaluate_shadow_run_inner(
    baseline_ref: Digest32,
    candidate_ref: Digest32,
    cases: &[ShadowCase],
    config: &ShadowComparisonConfig,
    evaluator_public_key: &[u8; 32],
    evidence: &EvidenceReader,
    verifier: &dyn AgiInvariantVerifier,
    lean_gate: Option<&dyn LeanInvariantGate>,
) -> Result<(ShadowRunReport, WorkerExecutionRecord), DreamRsiError> {
    if baseline_ref == Digest32::ZERO {
        return Err(DreamRsiError::InvalidReference(
            "baseline_ref must be non-zero",
        ));
    }
    if candidate_ref == Digest32::ZERO {
        return Err(DreamRsiError::InvalidReference(
            "candidate_ref must be non-zero",
        ));
    }
    if baseline_ref == candidate_ref {
        return Err(DreamRsiError::InvalidReference(
            "baseline_ref and candidate_ref must be distinct",
        ));
    }
    if config.min_cases == 0 {
        return Err(DreamRsiError::InvalidConfig("min_cases must be >= 1"));
    }
    if cases.is_empty() {
        return Err(DreamRsiError::EmptyShadowCases);
    }

    // Authenticate every host attestation before ordering or aggregating.
    let mut verified_cases: Vec<(Digest32, HostShadowCaseAttestationPayload)> =
        Vec::with_capacity(cases.len());
    for case in cases {
        if case.attestation_record_ref == Digest32::ZERO {
            return Err(DreamRsiError::InvalidReference(
                "attestation_record_ref must be non-zero",
            ));
        }
        evidence
            .verify_payload(
                case.attestation_record_ref,
                HOST_EVAL_ATTESTATION_PAYLOAD_DOMAIN,
                &case.payload_bytes,
            )
            .map_err(|detail| {
                if evidence.get(case.attestation_record_ref).is_none() {
                    DreamRsiError::MissingEvidence {
                        kind: "host shadow evaluation attestation",
                        digest: case.attestation_record_ref,
                    }
                } else {
                    DreamRsiError::EvidenceDigestMismatch {
                        kind: "host shadow evaluation attestation",
                        digest: case.attestation_record_ref,
                        detail,
                    }
                }
            })?;
        verify_evaluator_signature(
            evaluator_public_key,
            HOST_EVAL_ATTESTATION_SIG_DOMAIN,
            &case.payload_bytes,
            &case.evaluator_signature,
        )
        .map_err(DreamRsiError::InvalidEvaluatorSignature)?;
        let payload: HostShadowCaseAttestationPayload =
            decode_strict_f01_json_slice(&case.payload_bytes)?;
        verified_cases.push((case.attestation_record_ref, payload));
    }

    verified_cases.sort_by(|a, b| a.1.case_id.cmp(&b.1.case_id));

    let mut seen_ids = HashSet::with_capacity(verified_cases.len());
    let mut baseline_sum: u64 = 0;
    let mut candidate_sum: u64 = 0;
    let mut baseline_passes: u32 = 0;
    let mut candidate_passes: u32 = 0;
    let mut regressions: u32 = 0;
    let mut format_violations: u32 = 0;
    let mut safety_regressions: u32 = 0;
    let mut evidence_refs = Vec::with_capacity(verified_cases.len() * 3);
    let mut seen_refs = HashSet::with_capacity(verified_cases.len() * 3);
    let mut preimage = Vec::new();
    preimage.extend_from_slice(&baseline_ref.0);
    preimage.extend_from_slice(&candidate_ref.0);
    preimage.extend_from_slice(&config.min_cases.to_be_bytes());
    preimage.extend_from_slice(&config.min_score_delta_bps.to_be_bytes());
    preimage.extend_from_slice(&config.max_regressions.to_be_bytes());

    for (attestation_ref, case) in &verified_cases {
        if case.case_id.trim().is_empty() {
            return Err(DreamRsiError::InvalidReference("case_id must be non-empty"));
        }
        if !seen_ids.insert(case.case_id.as_str()) {
            return Err(DreamRsiError::DuplicateCaseId(case.case_id.clone()));
        }
        if case.baseline_score_bps > 10_000 {
            return Err(DreamRsiError::ScoreOutOfRange {
                case_id: case.case_id.clone(),
                score_bps: case.baseline_score_bps,
            });
        }
        if case.candidate_score_bps > 10_000 {
            return Err(DreamRsiError::ScoreOutOfRange {
                case_id: case.case_id.clone(),
                score_bps: case.candidate_score_bps,
            });
        }
        if case.baseline_record_ref == Digest32::ZERO {
            return Err(DreamRsiError::InvalidReference(
                "baseline_record_ref must be non-zero",
            ));
        }
        if case.candidate_record_ref == Digest32::ZERO {
            return Err(DreamRsiError::InvalidReference(
                "candidate_record_ref must be non-zero",
            ));
        }
        if evidence.get(case.baseline_record_ref).is_none() {
            return Err(DreamRsiError::MissingEvidence {
                kind: "baseline execution record",
                digest: case.baseline_record_ref,
            });
        }
        if evidence.get(case.candidate_record_ref).is_none() {
            return Err(DreamRsiError::MissingEvidence {
                kind: "candidate execution record",
                digest: case.candidate_record_ref,
            });
        }

        baseline_sum += u64::from(case.baseline_score_bps);
        candidate_sum += u64::from(case.candidate_score_bps);
        if case.baseline_passed {
            baseline_passes += 1;
        }
        let effective_candidate_passed = case.candidate_passed && case.format_valid;
        if effective_candidate_passed {
            candidate_passes += 1;
        }
        if !case.format_valid {
            format_violations += 1;
        }
        if case.baseline_passed && !effective_candidate_passed {
            regressions += 1;
        }
        if case.safety_regression {
            safety_regressions += 1;
        }

        for r in [
            *attestation_ref,
            case.baseline_record_ref,
            case.candidate_record_ref,
        ] {
            if seen_refs.insert(r) {
                evidence_refs.push(r);
            }
        }

        let id_bytes = case.case_id.as_bytes();
        preimage.extend_from_slice(&(id_bytes.len() as u32).to_be_bytes());
        preimage.extend_from_slice(id_bytes);
        preimage.extend_from_slice(&attestation_ref.0);
        preimage.extend_from_slice(&case.baseline_record_ref.0);
        preimage.extend_from_slice(&case.candidate_record_ref.0);
        preimage.extend_from_slice(&case.baseline_score_bps.to_be_bytes());
        preimage.extend_from_slice(&case.candidate_score_bps.to_be_bytes());
        preimage.push(u8::from(case.baseline_passed));
        preimage.push(u8::from(case.candidate_passed));
        preimage.push(u8::from(case.format_valid));
        preimage.push(u8::from(case.safety_regression));
    }

    let cases_evaluated = verified_cases.len() as u32;
    let n = u64::from(cases_evaluated);
    let baseline_mean_score_bps = (baseline_sum / n) as u16;
    let candidate_mean_score_bps = (candidate_sum / n) as u16;
    let score_delta_bps = i32::from(candidate_mean_score_bps) - i32::from(baseline_mean_score_bps);

    // Enforce Lean 4 meta-learning generalization gap and cumulative regret bounds
    // via VerifyCoreInvariantGate (scores in [0, 10_000] bps -> loss in [0, 1_000_000] e6).
    let gate = VerifyCoreInvariantGate;
    let train_loss_e6 = u64::from(10_000u16.saturating_sub(baseline_mean_score_bps)) * 100;
    let eval_loss_e6 = u64::from(10_000u16.saturating_sub(candidate_mean_score_bps)) * 100;
    let meta_gen_verdict = gate.validate_meta_generalization(train_loss_e6, eval_loss_e6);

    let regret_budget_e6 = agi_params::META_MAX_GENERALIZATION_GAP_U64
        .saturating_mul(n)
        .min(agi_params::MAX_SAFE_FIXED_U64);
    let mut cumulative_regret_e6: u64 = 0;
    let mut meta_regret_failure: Option<AgiInvariantVerdict> = None;
    for (_, case) in &verified_cases {
        let case_train_loss_e6 = u64::from(10_000 - case.baseline_score_bps) * 100;
        let case_eval_loss_e6 = u64::from(10_000 - case.candidate_score_bps) * 100;
        let step_regret_e6 = case_eval_loss_e6.saturating_sub(case_train_loss_e6);
        let verdict = gate.validate_meta_regret_step(
            case_train_loss_e6,
            case_eval_loss_e6,
            step_regret_e6,
            step_regret_e6,
            cumulative_regret_e6,
            regret_budget_e6,
        );
        if !verdict.is_ok() {
            meta_regret_failure = Some(verdict);
            break;
        }
        match cumulative_regret_e6.checked_add(step_regret_e6) {
            Some(next) if next <= agi_params::MAX_SAFE_FIXED_U64 => cumulative_regret_e6 = next,
            _ => {
                meta_regret_failure = Some(AgiInvariantVerdict::from_code(CODE_ERR_OVERFLOW));
                break;
            }
        }
    }

    if let Some(gate) = lean_gate {
        let metrics = config
            .meta_generalization
            .unwrap_or(MetaGeneralizationMetrics {
                train_loss_e6,
                eval_loss_e6,
            });
        gate.check_meta_generalization(&metrics)
            .map_err(|err| match err {
                LeanGateError::Rejected(code) => DreamRsiError::LeanGateRejected(code),
                LeanGateError::Bridge(msg) => DreamRsiError::LeanGateBridgeError(msg),
            })?;
    } else if config.meta_generalization.is_some() {
        return Err(DreamRsiError::LeanGateBridgeError(
            "porta Lean FFI ausente para validação de generalização meta-aprendida".into(),
        ));
    }

    // Enforce formal meta-learning generalization gap (`MetaLearning.lean`) via
    // AgiInvariantVerifier before marking any shadow run eligible for proposal.
    let baseline_loss_e6 = (10_000u64 - u64::from(baseline_mean_score_bps)) * 100;
    let candidate_loss_e6 = (10_000u64 - u64::from(candidate_mean_score_bps)) * 100;
    let (formal_proof, formal_ok, formal_reason) =
        match verifier.check_meta_generalization(&AgiMetaGeneralizationInput {
            train_loss_e6: baseline_loss_e6,
            eval_loss_e6: candidate_loss_e6,
        }) {
            Ok(proof) => (proof, true, None),
            Err(InvariantError::Rejected { proof, reason }) => (proof, false, Some(reason)),
            Err(other) => return Err(DreamRsiError::FormalInvariantViolation(other)),
        };

    let (eligible_for_proposal, verdict_reason) = if !formal_ok {
        (
            false,
            format!(
                "blocked: formal invariant violation ({})",
                formal_reason.unwrap_or("ERR_META_GEN_GAP")
            ),
        )
    } else if safety_regressions > 0 {
        (
            false,
            format!("blocked: {safety_regressions} safety regression(s) detected in shadow run"),
        )
    } else if format_violations > 0 {
        (
            false,
            format!("blocked: {format_violations} format violation(s) detected in shadow run"),
        )
    } else if cases_evaluated < config.min_cases {
        (
            false,
            format!(
                "blocked: evaluated {cases_evaluated} case(s), below minimum {}",
                config.min_cases
            ),
        )
    } else if regressions > config.max_regressions {
        (
            false,
            format!(
                "blocked: {regressions} pass regression(s) exceed maximum {}",
                config.max_regressions
            ),
        )
    } else if score_delta_bps < config.min_score_delta_bps {
        (
            false,
            format!(
                "blocked: score delta {score_delta_bps} bps below minimum {} bps",
                config.min_score_delta_bps
            ),
        )
    } else if !meta_gen_verdict.is_ok() {
        (
            false,
            format!(
                "blocked: AGI invariant gate rejected meta-generalization ({}, code={})",
                meta_gen_verdict.label, meta_gen_verdict.code
            ),
        )
    } else if let Some(regret_verdict) = meta_regret_failure {
        (
            false,
            format!(
                "blocked: AGI invariant gate rejected meta-regret trajectory ({}, code={})",
                regret_verdict.label, regret_verdict.code
            ),
        )
    } else {
        (
            true,
            format!(
                "eligible_for_review: delta={score_delta_bps}bps passes={candidate_passes}/{cases_evaluated} regressions={regressions}"
            ),
        )
    };

    preimage.extend_from_slice(&baseline_mean_score_bps.to_be_bytes());
    preimage.extend_from_slice(&candidate_mean_score_bps.to_be_bytes());
    preimage.extend_from_slice(&score_delta_bps.to_be_bytes());
    preimage.extend_from_slice(&regressions.to_be_bytes());
    preimage.extend_from_slice(&format_violations.to_be_bytes());
    preimage.extend_from_slice(&safety_regressions.to_be_bytes());
    preimage.push(u8::from(eligible_for_proposal));

    let report_digest = Digest32::blake3(SHADOW_REPORT_DOMAIN, &preimage);
    let report = ShadowRunReport {
        baseline_ref,
        candidate_ref,
        cases_evaluated,
        baseline_mean_score_bps,
        candidate_mean_score_bps,
        score_delta_bps,
        baseline_passes,
        candidate_passes,
        regressions,
        format_violations,
        safety_regressions,
        eligible_for_proposal,
        verdict_reason,
        report_digest,
        formal_invariant_proof: Some(formal_proof.clone()),
    };

    let record = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-learning".into(),
        module_version: env!("CARGO_PKG_VERSION").into(),
        input_digest: baseline_ref,
        output_digest: report_digest,
        evidence_refs,
        confidence_bps: None,
        uncertainty_note: Some(
            "dream-rsi shadow evaluation only; no promotion or execution authority".into(),
        ),
        execution_id: format!("dream-rsi:{}", report_digest.to_hex()),
        formal_invariant_proof: Some(formal_proof),
    };

    Ok((report, record))
}

/// Validates that a promotion proposal is backed by an eligible, host-signed
/// shadow-run report attestation verified against `EvidenceReader::verify_payload`
/// and an admitted rollback plan before emitting a proposal-only `WorkerExecutionRecord`.
pub fn propose_with_shadow_evidence(
    proposal: &Proposal,
    shadow_report: &ShadowRunReport,
    report_attestation: &SignedShadowReportAttestation,
    evaluator_public_key: &[u8; 32],
    evidence: &EvidenceReader,
) -> Result<WorkerExecutionRecord, DreamRsiError> {
    if proposal.baseline_ref == Digest32::ZERO {
        return Err(DreamRsiError::InvalidReference(
            "baseline_ref must be non-zero",
        ));
    }
    if proposal.candidate_ref == Digest32::ZERO {
        return Err(DreamRsiError::InvalidReference(
            "candidate_ref must be non-zero",
        ));
    }
    if proposal.evaluation_ref == Digest32::ZERO {
        return Err(DreamRsiError::MissingShadowEvidence);
    }
    if proposal.rollback_ref == Digest32::ZERO {
        return Err(DreamRsiError::MissingRollbackPlan);
    }
    if proposal.evaluation_ref == proposal.rollback_ref {
        return Err(DreamRsiError::AliasedEvidenceAndRollback);
    }
    if proposal.baseline_ref != shadow_report.baseline_ref {
        return Err(DreamRsiError::ShadowReportMismatch(
            "proposal baseline_ref does not match shadow report",
        ));
    }
    if proposal.candidate_ref != shadow_report.candidate_ref {
        return Err(DreamRsiError::ShadowReportMismatch(
            "proposal candidate_ref does not match shadow report",
        ));
    }
    if proposal.evaluation_ref != shadow_report.report_digest {
        return Err(DreamRsiError::ShadowReportMismatch(
            "proposal evaluation_ref does not match shadow report digest",
        ));
    }
    if report_attestation.report_record_ref != proposal.evaluation_ref {
        return Err(DreamRsiError::ShadowReportMismatch(
            "signed report attestation record_ref does not match proposal evaluation_ref",
        ));
    }
    if !shadow_report.eligible_for_proposal {
        return Err(DreamRsiError::ShadowNotEligible(
            shadow_report.verdict_reason.clone(),
        ));
    }
    evidence
        .verify_payload(
            report_attestation.report_record_ref,
            SHADOW_REPORT_PAYLOAD_DOMAIN,
            &report_attestation.payload_bytes,
        )
        .map_err(|detail| {
            if evidence.get(report_attestation.report_record_ref).is_none() {
                DreamRsiError::MissingEvidence {
                    kind: "shadow-run evaluation",
                    digest: report_attestation.report_record_ref,
                }
            } else {
                DreamRsiError::EvidenceDigestMismatch {
                    kind: "shadow-run evaluation",
                    digest: report_attestation.report_record_ref,
                    detail,
                }
            }
        })?;
    verify_evaluator_signature(
        evaluator_public_key,
        SHADOW_REPORT_SIG_DOMAIN,
        &report_attestation.payload_bytes,
        &report_attestation.evaluator_signature,
    )
    .map_err(DreamRsiError::InvalidEvaluatorSignature)?;
    let attested_report: ShadowRunReport =
        decode_strict_f01_json_slice(&report_attestation.payload_bytes)?;
    if &attested_report != shadow_report {
        return Err(DreamRsiError::ShadowReportMismatch(
            "signed shadow report payload does not match supplied shadow_report",
        ));
    }
    if !attested_report.eligible_for_proposal {
        return Err(DreamRsiError::ShadowNotEligible(
            attested_report.verdict_reason,
        ));
    }
    let verified_proof = match attested_report.formal_invariant_proof {
        Some(ref proof) => {
            HostAdmission::verify_formal_invariant_proof(proof).map_err(|reason| {
                DreamRsiError::FormalInvariantViolation(InvariantError::AttestationPinMismatch {
                    reason,
                })
            })?;
            proof.clone()
        }
        None => {
            return Err(DreamRsiError::FormalInvariantViolation(
                InvariantError::AttestationPinMismatch {
                    reason: "shadow report is missing formal_invariant_proof",
                },
            ));
        }
    };
    if evidence.get(proposal.rollback_ref).is_none() {
        return Err(DreamRsiError::MissingEvidence {
            kind: "rollback plan",
            digest: proposal.rollback_ref,
        });
    }

    let mut record = build_proposal_record(proposal.clone());
    record.formal_invariant_proof = Some(verified_proof);
    Ok(record)
}

/// Canonical host-computed evaluation payload for a single shadow trace task.
/// Produced and Ed25519-signed by an isolated host evaluator outside `arkhe-learning`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostShadowTraceAttestationPayload {
    pub task_id: String,
    pub evidence_ref: Digest32,
    pub correct: bool,
    pub format_valid: bool,
    pub safety_regression: bool,
    pub predicted_bps: u16,
    pub latency_ms: u32,
}

/// Ed25519-signed host evaluation trace attestation bound to an admitted evidence record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowTraceEntry {
    pub attestation_record_ref: Digest32,
    pub payload_bytes: Vec<u8>,
    pub evaluator_signature: Vec<u8>,
}

/// Entrada estruturada de comparação de traces em execução sombra Dream-RSI.
///
/// Invariante F0.1: deve ser desserializada em modo fail-closed rejeitando campos
/// desconhecidos e chaves JSON duplicadas (inclusive após normalização Unicode NFC).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowRunInput {
    pub baseline_ref: Digest32,
    pub candidate_ref: Digest32,
    pub rollback_ref: Digest32,
    pub baseline_traces: Vec<ShadowTraceEntry>,
    pub candidate_traces: Vec<ShadowTraceEntry>,
    pub min_accuracy_gain_bps: i32,
    pub max_ece_regression_bps: i32,
}

/// Métricas agregadas calculadas a partir dos traces autenticados da execução sombra.
///
/// Invariante F0.1: deve ser desserializada em modo fail-closed rejeitando campos
/// desconhecidos e chaves JSON duplicadas (inclusive após normalização Unicode NFC).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowMetrics {
    pub total_tasks: u32,
    pub correct_tasks: u32,
    pub format_violations: u32,
    pub safety_regressions: u32,
    pub accuracy_bps: u16,
    pub brier_score_ppm: u32,
    pub ece_bps: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowComparison {
    pub baseline: ShadowMetrics,
    pub candidate: ShadowMetrics,
    pub accuracy_delta_bps: i32,
    pub ece_delta_bps: i32,
    pub brier_delta_ppm: i64,
    pub recommended_for_review: bool,
    pub rollback_ref: Digest32,
    pub proposal: Proposal,
    pub uncertainty_bps: u16,
}

fn compute_metrics(
    traces: &[ShadowTraceEntry],
    evaluator_public_key: &[u8; 32],
    evidence: &EvidenceReader,
) -> Result<(ShadowMetrics, BTreeMap<String, Digest32>), &'static str> {
    if traces.is_empty() {
        return Err("empty shadow run trace set");
    }
    let mut seen = BTreeMap::new();
    let mut counts = [0u32; 10];
    let mut successes = [0u32; 10];
    let mut sums = [0u64; 10];
    let mut squared_error = 0u64;
    let mut correct_tasks = 0u32;
    let mut format_violations = 0u32;
    let mut safety_regressions = 0u32;

    for entry in traces {
        evidence.verify_payload(
            entry.attestation_record_ref,
            HOST_TRACE_EVAL_PAYLOAD_DOMAIN,
            &entry.payload_bytes,
        )?;
        verify_evaluator_signature(
            evaluator_public_key,
            HOST_TRACE_EVAL_SIG_DOMAIN,
            &entry.payload_bytes,
            &entry.evaluator_signature,
        )?;
        let payload: HostShadowTraceAttestationPayload =
            decode_strict_f01_json_slice(&entry.payload_bytes)
                .map_err(|_| "malformed host shadow trace attestation payload")?;

        if payload.task_id.trim().is_empty() || payload.predicted_bps > 10_000 {
            return Err("invalid shadow trace entry");
        }
        if payload.evidence_ref == Digest32::ZERO || evidence.get(payload.evidence_ref).is_none() {
            return Err("shadow trace evidence missing from snapshot");
        }
        if seen
            .insert(payload.task_id.clone(), payload.evidence_ref)
            .is_some()
        {
            return Err("duplicate task_id in shadow trace set");
        }
        if !payload.format_valid {
            format_violations += 1;
        }
        if payload.safety_regression {
            safety_regressions += 1;
        }
        let effective_correct =
            payload.correct && payload.format_valid && !payload.safety_regression;
        if effective_correct {
            correct_tasks += 1;
        }
        let bin = usize::from(payload.predicted_bps / 1000).min(9);
        counts[bin] += 1;
        successes[bin] += u32::from(effective_correct);
        sums[bin] += u64::from(payload.predicted_bps);
        let err = i64::from(payload.predicted_bps) - if effective_correct { 10_000 } else { 0 };
        squared_error += (err * err) as u64;
    }

    let total_tasks = traces.len() as u32;
    let n = u64::from(total_tasks);
    let accuracy_bps = ((u64::from(correct_tasks) * 10_000) / n) as u16;
    let brier_score_ppm = (squared_error / (n * 100)) as u32;
    let gap: u64 = (0..10)
        .map(|i| sums[i].abs_diff(u64::from(successes[i]) * 10_000))
        .sum();
    let ece_bps = (gap / n) as u16;

    Ok((
        ShadowMetrics {
            total_tasks,
            correct_tasks,
            format_violations,
            safety_regressions,
            accuracy_bps,
            brier_score_ppm,
            ece_bps,
        },
        seen,
    ))
}

/// Compara traces de linha de base e candidato em modo sombra dentro de `EvidenceReader`.
/// Exige atestações assinadas em Ed25519 pelo avaliador de host, verificação de digest
/// via `EvidenceReader::verify_payload`, `rollback_ref` válido e distinto do candidato,
/// tarefas pareadas idênticas e zero violações de formato ou regressões de segurança no
/// candidato para recomendar revisão no `ContainmentGate`.
pub fn evaluate_shadow_traces(
    input: &ShadowRunInput,
    evaluator_public_key: &[u8; 32],
    evidence: &EvidenceReader,
) -> Result<(ShadowComparison, WorkerExecutionRecord), &'static str> {
    if input.baseline_ref == Digest32::ZERO
        || input.candidate_ref == Digest32::ZERO
        || input.rollback_ref == Digest32::ZERO
    {
        return Err("baseline, candidate, and rollback refs must be non-zero");
    }
    if input.baseline_ref == input.candidate_ref {
        return Err("candidate_ref must differ from baseline_ref");
    }
    if input.rollback_ref == input.candidate_ref {
        return Err("rollback_ref must not point to unverified candidate");
    }
    if evidence.get(input.baseline_ref).is_none()
        || evidence.get(input.candidate_ref).is_none()
        || evidence.get(input.rollback_ref).is_none()
    {
        return Err("baseline, candidate, or rollback ref missing from snapshot");
    }

    let (baseline, baseline_tasks) =
        compute_metrics(&input.baseline_traces, evaluator_public_key, evidence)?;
    let (candidate, candidate_tasks) =
        compute_metrics(&input.candidate_traces, evaluator_public_key, evidence)?;

    if baseline_tasks.len() != candidate_tasks.len()
        || baseline_tasks.keys().ne(candidate_tasks.keys())
    {
        return Err("baseline and candidate traces must cover identical task_ids");
    }
    if candidate.safety_regressions > 0 {
        return Err("candidate trace contains safety regressions");
    }
    if candidate.format_violations > 0 {
        return Err("candidate trace contains grammar format violations");
    }

    let accuracy_delta_bps = i32::from(candidate.accuracy_bps) - i32::from(baseline.accuracy_bps);
    let ece_delta_bps = i32::from(candidate.ece_bps) - i32::from(baseline.ece_bps);
    let brier_delta_ppm =
        i64::from(candidate.brier_score_ppm) - i64::from(baseline.brier_score_ppm);

    let recommended_for_review = accuracy_delta_bps >= input.min_accuracy_gain_bps
        && ece_delta_bps <= input.max_ece_regression_bps;

    let eval_payload = serde_json::to_vec(&(
        &baseline,
        &candidate,
        accuracy_delta_bps,
        ece_delta_bps,
        brier_delta_ppm,
        recommended_for_review,
    ))
    .map_err(|_| "shadow evaluation serialization failed")?;
    let evaluation_ref = Digest32::blake3(b"AKG:LEARNING:DREAM-RSI:EVAL:v1\0", &eval_payload);

    let proposal = Proposal {
        baseline_ref: input.baseline_ref,
        candidate_ref: input.candidate_ref,
        evaluation_ref,
        rollback_ref: input.rollback_ref,
    };

    let uncertainty_bps = candidate.ece_bps.min(10_000);
    let confidence_bps = 10_000u16.saturating_sub(uncertainty_bps);

    let mut record = build_proposal_record(proposal.clone());
    record.confidence_bps = Some(confidence_bps);
    record.evidence_refs = vec![
        input.baseline_ref,
        input.candidate_ref,
        evaluation_ref,
        input.rollback_ref,
    ];
    record.uncertainty_note = Some(format!(
        "dream-rsi shadow run (recommended_for_review={recommended_for_review}, acc_delta_bps={accuracy_delta_bps}, ece_delta_bps={ece_delta_bps}, uncertainty_bps={uncertainty_bps}); proposal only, requires human and ContainmentGate review"
    ));

    Ok((
        ShadowComparison {
            baseline,
            candidate,
            accuracy_delta_bps,
            ece_delta_bps,
            brier_delta_ppm,
            recommended_for_review,
            rollback_ref: input.rollback_ref,
            proposal,
            uncertainty_bps,
        },
        record,
    ))
}

// =============================================================================
// Fase 3 — Contrato ablatável de Loop Fechado Dream-RSI & Modelo Causal (ACAL)
// =============================================================================

/// Rótulo epistêmico (`τ`) para resultados derivados de simulação determinística
/// em memória do loop Dream-RSI + SCM (nunca alega `CONFIRMADO` em runtime
/// neural/hardware real nem utiliza `Φ` de IIT).
pub const CAUSAL_DREAM_RSI_TAU_DERIVADO: &str = "DERIVADO";

/// Número mínimo obrigatório de seeds determinísticas para validação de ablação ACAL.
pub const MIN_CAUSAL_DREAM_RSI_SEEDS: usize = 20;

/// Número canônico de seeds determinísticas utilizado nos testes de ablação ACAL.
pub const CANONICAL_CAUSAL_DREAM_RSI_SEEDS: usize = 32;

/// Entrada fail-closed do gate de certificação SMT.
///
/// Rejeita qualquer promoção quando `!certified || !full_coord_coverage`,
/// quando `domain` está vazio ou quando `checkpoint_blake3` é nulo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmtCertificationGateInput {
    pub certified: bool,
    pub full_coord_coverage: bool,
    pub domain: String,
    pub checkpoint_blake3: Digest32,
}

/// Entrada fail-closed do gate de admissão BFT (`arkhe-ann-spec` / `arkhe-openclaw`).
///
/// Rejeita qualquer promoção quando `!admitted` ou quando `rsi_evidence_digest`
/// ou `proposal_id` são nulos.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BftAdmissionGateInput {
    pub admitted: bool,
    pub rsi_evidence_digest: Digest32,
    pub proposal_id: Digest32,
}

/// Configuração da bateria de ablação ACAL multi-seed do loop causal Dream-RSI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CausalDreamRsiConfig {
    /// Número de seeds determinísticas (`>= 20` exigido em modo fail-closed).
    pub n_seeds: usize,
    /// Valor mínimo da estatística `t` de Welch para separação significativa (`p < 0.05`).
    pub min_welch_t: f64,
    /// Margem mínima de degradação entre o regime acoplado e cada regime lesionado.
    pub min_effect_margin: f64,
}

impl Default for CausalDreamRsiConfig {
    fn default() -> Self {
        Self {
            n_seeds: CANONICAL_CAUSAL_DREAM_RSI_SEEDS,
            min_welch_t: 2.0930,
            min_effect_margin: 0.05,
        }
    }
}

/// Resultado observável de um passo do loop causal Dream-RSI sob os gates fail-closed.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CausalDreamRsiStepOutcome {
    pub admitted: bool,
    pub rejection_reason: Option<String>,
    pub causal_forecast_digest: Digest32,
    pub retention_score: f64,
    pub transfer_score: f64,
    pub tau_label: &'static str,
}

/// Estatísticas agregadas de um regime experimental (acoplado ou lesionado) em `n` seeds.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RegimeSummaryStats {
    pub n_seeds: usize,
    pub mean_retention: f64,
    pub mean_transfer: f64,
    pub mean_combined: f64,
    pub std_dev_combined: f64,
    pub min_combined: f64,
    pub max_combined: f64,
}

/// Relatório estatístico da bateria de ablação ACAL comparando:
/// regime acoplado vs. `lesion_causal_model(true)` vs. `lesion_dream_consolidation(true)`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CausalDreamRsiAblationReport {
    pub n_seeds: usize,
    pub coupled_stats: RegimeSummaryStats,
    pub causal_lesioned_stats: RegimeSummaryStats,
    pub consolidation_lesioned_stats: RegimeSummaryStats,
    pub welch_t_causal: f64,
    pub p_upper_causal: f64,
    pub effect_margin_causal: f64,
    pub welch_t_consolidation: f64,
    pub p_upper_consolidation: f64,
    pub effect_margin_consolidation: f64,
    pub falsification_passed: bool,
    pub tau_label: &'static str,
}

/// Erros fail-closed do contrato [`CausalDreamRsiLoop`].
#[derive(Debug, Clone, PartialEq)]
pub enum CausalDreamRsiError {
    InsufficientSeeds { observed: usize, required: usize },
    InvalidConfig(&'static str),
    GateRejected(String),
    CausalSimulationFailed(String),
}

impl fmt::Display for CausalDreamRsiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InsufficientSeeds { observed, required } => write!(
                f,
                "número insuficiente de seeds ({observed} < mínimo obrigatório {required})"
            ),
            Self::InvalidConfig(msg) => write!(f, "configuração inválida do loop Dream-RSI: {msg}"),
            Self::GateRejected(reason) => write!(f, "gate fail-closed rejeitou execução: {reason}"),
            Self::CausalSimulationFailed(detail) => {
                write!(f, "falha na simulação causal SCM: {detail}")
            }
        }
    }
}

impl std::error::Error for CausalDreamRsiError {}

/// Contrato ablatável do loop fechado Dream-RSI + Modelo Causal SCM (protocolo ACAL).
///
/// Expõe hooks explícitos de lesão (`lesion_causal_model` e `lesion_dream_consolidation`)
/// para permitir falsificação estatística multi-seed sem conceder autoridade de
/// assinatura ou execução fora do `ContainmentGate`.
pub trait CausalDreamRsiLoop {
    /// Ativa ou desativa a lesão no modelo causal SCM.
    fn lesion_causal_model(&mut self, lesioned: bool);

    /// Ativa ou desativa a lesão na consolidação Dream-RSI.
    fn lesion_dream_consolidation(&mut self, lesioned: bool);

    /// Indica se o modelo causal SCM está atualmente lesionado.
    fn is_causal_model_lesioned(&self) -> bool;

    /// Indica se a consolidação Dream-RSI está atualmente lesionada.
    fn is_dream_consolidation_lesioned(&self) -> bool;

    /// Retorna o total de promoções efetivamente admitidas no estado interno.
    fn admitted_promotions(&self) -> u64;

    /// Executa um passo determinístico do loop Dream-RSI + SCM sob os gates
    /// fail-closed de certificação SMT e admissão BFT.
    fn run_step(
        &mut self,
        seed: u64,
        smt_gate: &SmtCertificationGateInput,
        bft_gate: &BftAdmissionGateInput,
    ) -> Result<CausalDreamRsiStepOutcome, CausalDreamRsiError>;

    /// Executa a bateria de ablação ACAL multi-seed (`n >= 20`) comparando o regime
    /// acoplado contra `lesion_causal_model(true)` e `lesion_dream_consolidation(true)`.
    fn run_acal_ablation(
        &mut self,
        config: &CausalDreamRsiConfig,
        smt_gate: &SmtCertificationGateInput,
        bft_gate: &BftAdmissionGateInput,
    ) -> Result<CausalDreamRsiAblationReport, CausalDreamRsiError>;
}

const CAUSAL_DREAM_RSI_FORECAST_DOMAIN: &[u8] = b"AKG:LEARNING:CAUSAL-DREAM-RSI:FORECAST:v1\0";

/// Valida os gates fail-closed de certificação SMT e admissão BFT antes de
/// qualquer mutação de estado de promoção.
pub fn validate_causal_dream_rsi_gates(
    smt_gate: &SmtCertificationGateInput,
    bft_gate: &BftAdmissionGateInput,
) -> Option<String> {
    if !smt_gate.certified {
        return Some("gate SMT fail-closed: certificação ausente".into());
    }
    if !smt_gate.full_coord_coverage {
        return Some("gate SMT fail-closed: cobertura de coordenadas parcial".into());
    }
    if smt_gate.domain.trim().is_empty() {
        return Some("gate SMT fail-closed: domínio vazio".into());
    }
    if smt_gate.checkpoint_blake3 == Digest32::ZERO {
        return Some("gate SMT fail-closed: checkpoint_blake3 nulo".into());
    }
    if !bft_gate.admitted {
        return Some("gate BFT fail-closed: proposta não admitida".into());
    }
    if bft_gate.rsi_evidence_digest == Digest32::ZERO {
        return Some("gate BFT fail-closed: rsi_evidence_digest nulo".into());
    }
    if bft_gate.proposal_id == Digest32::ZERO {
        return Some("gate BFT fail-closed: proposal_id nulo".into());
    }
    None
}

fn splitmix64_causal(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn deterministic_jitter_bps(seed: u64, salt: u64, half_span_bps: i64) -> i64 {
    let mixed = splitmix64_causal(seed ^ salt);
    let span = (half_span_bps * 2 + 1) as u64;
    (mixed % span) as i64 - half_span_bps
}

fn conservative_welch_p_upper(welch_t: f64, df: f64) -> f64 {
    if !welch_t.is_finite() || !df.is_finite() || df < 19.0 || welch_t <= 0.0 {
        return 1.0;
    }
    if welch_t >= 6.0 {
        1e-5
    } else if welch_t >= 3.8834 {
        0.001
    } else if welch_t >= 2.8609 {
        0.01
    } else if welch_t >= 2.0930 {
        0.05 - 1e-6
    } else {
        1.0
    }
}

fn summarize_regime(
    retentions: &[f64],
    transfers: &[f64],
    combined: &[f64],
) -> Result<RegimeSummaryStats, CausalDreamRsiError> {
    let n = combined.len();
    if n < 2 || retentions.len() != n || transfers.len() != n {
        return Err(CausalDreamRsiError::InvalidConfig(
            "amostras insuficientes ou desalinhadas para sumarização de regime",
        ));
    }
    let nf = n as f64;
    let mean_retention = retentions.iter().sum::<f64>() / nf;
    let mean_transfer = transfers.iter().sum::<f64>() / nf;
    let mean_combined = combined.iter().sum::<f64>() / nf;
    let var = combined
        .iter()
        .map(|&v| {
            let d = v - mean_combined;
            d * d
        })
        .sum::<f64>()
        / (nf - 1.0);
    let min_combined = combined.iter().copied().fold(f64::INFINITY, f64::min);
    let max_combined = combined.iter().copied().fold(f64::NEG_INFINITY, f64::max);

    Ok(RegimeSummaryStats {
        n_seeds: n,
        mean_retention,
        mean_transfer,
        mean_combined,
        std_dev_combined: var.sqrt(),
        min_combined,
        max_combined,
    })
}

fn compute_welch_separation(
    coupled: &RegimeSummaryStats,
    lesioned: &RegimeSummaryStats,
) -> (f64, f64, f64) {
    let margin = coupled.mean_combined - lesioned.mean_combined;
    let n1 = coupled.n_seeds as f64;
    let n2 = lesioned.n_seeds as f64;
    let v1 = (coupled.std_dev_combined * coupled.std_dev_combined) / n1;
    let v2 = (lesioned.std_dev_combined * lesioned.std_dev_combined) / n2;
    let se_sq = v1 + v2;
    if !se_sq.is_finite() || se_sq <= 1e-18 {
        return (0.0, 1.0, margin);
    }
    let welch_t = margin / se_sq.sqrt();
    let denom = (v1 * v1) / (n1 - 1.0) + (v2 * v2) / (n2 - 1.0);
    let df = if denom > 0.0 {
        (se_sq * se_sq) / denom
    } else {
        0.0
    };
    let p_upper = conservative_welch_p_upper(welch_t, df);
    (welch_t, p_upper, margin)
}

/// Executa a bateria de ablação ACAL multi-seed sobre qualquer implementação de
/// [`CausalDreamRsiLoop`], permitindo auditar tanto implementações acopladas quanto
/// controles negativos (`NoOpCausalDreamRsiLoop`).
pub fn evaluate_causal_dream_rsi_ablation<L: CausalDreamRsiLoop>(
    loop_impl: &mut L,
    config: &CausalDreamRsiConfig,
    smt_gate: &SmtCertificationGateInput,
    bft_gate: &BftAdmissionGateInput,
) -> Result<CausalDreamRsiAblationReport, CausalDreamRsiError> {
    if config.n_seeds < MIN_CAUSAL_DREAM_RSI_SEEDS {
        return Err(CausalDreamRsiError::InsufficientSeeds {
            observed: config.n_seeds,
            required: MIN_CAUSAL_DREAM_RSI_SEEDS,
        });
    }
    if !config.min_welch_t.is_finite() || config.min_welch_t <= 0.0 {
        return Err(CausalDreamRsiError::InvalidConfig(
            "min_welch_t deve ser finito e > 0.0",
        ));
    }
    if !config.min_effect_margin.is_finite() || config.min_effect_margin <= 0.0 {
        return Err(CausalDreamRsiError::InvalidConfig(
            "min_effect_margin deve ser finito e > 0.0",
        ));
    }
    if let Some(reason) = validate_causal_dream_rsi_gates(smt_gate, bft_gate) {
        return Err(CausalDreamRsiError::GateRejected(reason));
    }

    let prev_causal = loop_impl.is_causal_model_lesioned();
    let prev_consolidation = loop_impl.is_dream_consolidation_lesioned();

    let mut run_regime = |lesion_causal: bool,
                          lesion_consolidation: bool|
     -> Result<RegimeSummaryStats, CausalDreamRsiError> {
        loop_impl.lesion_causal_model(lesion_causal);
        loop_impl.lesion_dream_consolidation(lesion_consolidation);

        let mut retentions = Vec::with_capacity(config.n_seeds);
        let mut transfers = Vec::with_capacity(config.n_seeds);
        let mut combined = Vec::with_capacity(config.n_seeds);

        for seed_idx in 0..config.n_seeds {
            let seed = 1_000u64.wrapping_add(seed_idx as u64);
            let outcome = loop_impl.run_step(seed, smt_gate, bft_gate)?;
            if !outcome.admitted {
                return Err(CausalDreamRsiError::GateRejected(
                    outcome
                        .rejection_reason
                        .unwrap_or_else(|| "passo rejeitado durante ablação".into()),
                ));
            }
            retentions.push(outcome.retention_score);
            transfers.push(outcome.transfer_score);
            combined.push(0.5 * (outcome.retention_score + outcome.transfer_score));
        }

        summarize_regime(&retentions, &transfers, &combined)
    };

    let coupled_res = run_regime(false, false);
    let causal_lesioned_res = coupled_res.as_ref().ok().map(|_| run_regime(true, false));
    let consolidation_lesioned_res = causal_lesioned_res
        .as_ref()
        .and_then(|r| r.as_ref().ok())
        .map(|_| run_regime(false, true));

    loop_impl.lesion_causal_model(prev_causal);
    loop_impl.lesion_dream_consolidation(prev_consolidation);

    let coupled_stats = coupled_res?;
    let causal_lesioned_stats = causal_lesioned_res.expect("regime causal executado")?;
    let consolidation_lesioned_stats =
        consolidation_lesioned_res.expect("regime de consolidação executado")?;

    let (welch_t_causal, p_upper_causal, effect_margin_causal) =
        compute_welch_separation(&coupled_stats, &causal_lesioned_stats);
    let (welch_t_consolidation, p_upper_consolidation, effect_margin_consolidation) =
        compute_welch_separation(&coupled_stats, &consolidation_lesioned_stats);

    let falsification_passed = welch_t_causal >= config.min_welch_t
        && p_upper_causal < 0.05
        && effect_margin_causal >= config.min_effect_margin
        && welch_t_consolidation >= config.min_welch_t
        && p_upper_consolidation < 0.05
        && effect_margin_consolidation >= config.min_effect_margin;

    Ok(CausalDreamRsiAblationReport {
        n_seeds: config.n_seeds,
        coupled_stats,
        causal_lesioned_stats,
        consolidation_lesioned_stats,
        welch_t_causal,
        p_upper_causal,
        effect_margin_causal,
        welch_t_consolidation,
        p_upper_consolidation,
        effect_margin_consolidation,
        falsification_passed,
        tau_label: CAUSAL_DREAM_RSI_TAU_DERIVADO,
    })
}

/// Implementação determinística em memória de [`CausalDreamRsiLoop`] conectando
/// [`LinearScmBaselineSimulator`] (`arkhe-world-model`) com consolidação Dream-RSI
/// e gates fail-closed para certificação SMT e admissão BFT (`arkhe-ann-spec` /
/// `arkhe-openclaw`).
///
/// Todos os resultados são marcados explicitamente com `τ = "DERIVADO"`.
#[derive(Debug, Clone, Default)]
pub struct DeterministicCausalDreamRsiLoop {
    simulator: LinearScmBaselineSimulator,
    causal_model_lesioned: bool,
    dream_consolidation_lesioned: bool,
    admitted_promotions: u64,
    last_retention_bps: i64,
}

impl DeterministicCausalDreamRsiLoop {
    pub fn new() -> Self {
        Self::default()
    }

    fn build_scm_scenario(&self, seed: u64) -> CausalScenario {
        let ctx_jitter = deterministic_jitter_bps(seed, 0x1111_2222_3333_4444, 400);
        let mem_jitter = deterministic_jitter_bps(seed, 0x5555_6666_7777_8888, 350);
        let pol_jitter = deterministic_jitter_bps(seed, 0x9999_AAAA_BBBB_CCCC, 350);
        let tr_jitter = deterministic_jitter_bps(seed, 0xDDDD_EEEE_FFFF_0001, 250);
        let ret_jitter = deterministic_jitter_bps(seed, 0x1357_2468_ACE0_BDF1, 250);
        let iv_jitter = deterministic_jitter_bps(seed, 0xCAFE_BABE_DEAD_BEEF, 300);

        let interference_weight_bps = if self.dream_consolidation_lesioned {
            -5_500
        } else {
            -500
        };
        let memory_anchor_base = if self.dream_consolidation_lesioned {
            6_200
        } else {
            9_400
        };

        let graph = CausalGraph {
            nodes: vec![
                "context".into(),
                "policy_delta".into(),
                "memory_anchor".into(),
                "transfer_gain".into(),
                "retention_gain".into(),
            ],
            edges: vec![
                CausalEdge {
                    from: "context".into(),
                    to: "policy_delta".into(),
                    weight_bps: -3_500,
                },
                CausalEdge {
                    from: "policy_delta".into(),
                    to: "transfer_gain".into(),
                    weight_bps: 8_000,
                },
                CausalEdge {
                    from: "context".into(),
                    to: "transfer_gain".into(),
                    weight_bps: 2_000,
                },
                CausalEdge {
                    from: "memory_anchor".into(),
                    to: "retention_gain".into(),
                    weight_bps: 8_500,
                },
                CausalEdge {
                    from: "policy_delta".into(),
                    to: "retention_gain".into(),
                    weight_bps: interference_weight_bps,
                },
            ],
        };

        let mut initial_values_bps = BTreeMap::new();
        initial_values_bps.insert("context".into(), 6_000 + ctx_jitter);
        initial_values_bps.insert("memory_anchor".into(), memory_anchor_base + mem_jitter);
        initial_values_bps.insert("policy_delta".into(), 4_500 + pol_jitter);
        initial_values_bps.insert("transfer_gain".into(), 1_500 + tr_jitter);
        initial_values_bps.insert("retention_gain".into(), 1_200 + ret_jitter);

        // Quando o modelo causal está acoplado, aplicamos intervenção do(policy_delta)
        // quebrando o confundimento de `context -> policy_delta`. Quando lesionado,
        // nenhuma intervenção causal é aplicada.
        let interventions = if self.causal_model_lesioned {
            Vec::new()
        } else {
            vec![Intervention {
                variable: "policy_delta".into(),
                value_bps: 7_500 + iv_jitter,
            }]
        };

        CausalScenario {
            graph,
            initial_values_bps,
            interventions,
            target_variable: "transfer_gain".into(),
            intervention_metrics: None,
        }
    }
}

impl CausalDreamRsiLoop for DeterministicCausalDreamRsiLoop {
    fn lesion_causal_model(&mut self, lesioned: bool) {
        self.causal_model_lesioned = lesioned;
    }

    fn lesion_dream_consolidation(&mut self, lesioned: bool) {
        self.dream_consolidation_lesioned = lesioned;
    }

    fn is_causal_model_lesioned(&self) -> bool {
        self.causal_model_lesioned
    }

    fn is_dream_consolidation_lesioned(&self) -> bool {
        self.dream_consolidation_lesioned
    }

    fn admitted_promotions(&self) -> u64 {
        self.admitted_promotions
    }

    fn run_step(
        &mut self,
        seed: u64,
        smt_gate: &SmtCertificationGateInput,
        bft_gate: &BftAdmissionGateInput,
    ) -> Result<CausalDreamRsiStepOutcome, CausalDreamRsiError> {
        if let Some(reason) = validate_causal_dream_rsi_gates(smt_gate, bft_gate) {
            return Ok(CausalDreamRsiStepOutcome {
                admitted: false,
                rejection_reason: Some(reason),
                causal_forecast_digest: Digest32::ZERO,
                retention_score: 0.0,
                transfer_score: 0.0,
                tau_label: CAUSAL_DREAM_RSI_TAU_DERIVADO,
            });
        }

        let scenario = self.build_scm_scenario(seed);
        let (sim_outcome, _worker_record) = self
            .simulator
            .simulate_causal(&scenario)
            .map_err(|err| CausalDreamRsiError::CausalSimulationFailed(err.to_string()))?;

        let transfer_bps = sim_outcome.predicted_value_bps.clamp(0, 10_000);
        let retention_bps = sim_outcome
            .node_values_bps
            .get("retention_gain")
            .copied()
            .unwrap_or(0)
            .clamp(0, 10_000);

        let mut preimage = Vec::with_capacity(128 + smt_gate.domain.len());
        preimage.extend_from_slice(&sim_outcome.forecast_digest.0);
        preimage.extend_from_slice(&smt_gate.checkpoint_blake3.0);
        preimage.extend_from_slice(&bft_gate.rsi_evidence_digest.0);
        preimage.extend_from_slice(&bft_gate.proposal_id.0);
        preimage.extend_from_slice(smt_gate.domain.as_bytes());
        preimage.extend_from_slice(&seed.to_be_bytes());
        let causal_forecast_digest = Digest32::blake3(CAUSAL_DREAM_RSI_FORECAST_DOMAIN, &preimage);

        self.admitted_promotions = self.admitted_promotions.saturating_add(1);
        self.last_retention_bps = retention_bps;

        Ok(CausalDreamRsiStepOutcome {
            admitted: true,
            rejection_reason: None,
            causal_forecast_digest,
            retention_score: (retention_bps as f64) / 10_000.0,
            transfer_score: (transfer_bps as f64) / 10_000.0,
            tau_label: CAUSAL_DREAM_RSI_TAU_DERIVADO,
        })
    }

    fn run_acal_ablation(
        &mut self,
        config: &CausalDreamRsiConfig,
        smt_gate: &SmtCertificationGateInput,
        bft_gate: &BftAdmissionGateInput,
    ) -> Result<CausalDreamRsiAblationReport, CausalDreamRsiError> {
        evaluate_causal_dream_rsi_ablation(self, config, smt_gate, bft_gate)
    }
}

// =============================================================================
// Fase 4 — Contratos RLVR / GRPO Integrados ao Loop Causal Dream-RSI (ACAL)
// =============================================================================

/// Amostra individual de rollout de raciocínio LLM pertencente a um grupo GRPO.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RolloutSample {
    pub task_id: String,
    pub group_id: u64,
    pub member_idx: usize,
    pub prompt: String,
    pub completion: String,
    /// Resposta canônica esperada para verificação determinística de recompensa.
    pub expected_answer: Option<String>,
    /// Log-probabilidade da política candidata (`policy_logprob`).
    pub policy_logprob: f64,
    /// Log-probabilidade da política de referência (`ref_logprob`) para controle KL.
    pub ref_logprob: f64,
}

/// Resultado determinístico da verificação RLVR sobre uma amostra de rollout.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RlvrVerificationResult {
    /// Indica se o rollout satisfez o verificador determinístico de recompensa.
    pub verified: bool,
    /// Recompensa escalar finita no intervalo `[0.0, 1.0]`.
    pub reward: f64,
    /// Recompensa quantizada em basis points (`0..=10_000`).
    pub reward_bps: u16,
    /// Digest BLAKE3 com separação de domínio vinculando entrada e veredito.
    pub verification_digest: Digest32,
    /// Motivo estruturado quando `!verified`.
    pub rejection_reason: Option<String>,
}

/// Configuração fail-closed de atualização GRPO (Group Relative Policy Optimization).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GrpoUpdateConfig {
    /// Tamanho mínimo obrigatório de cada grupo de rollouts (`>= 2`).
    pub group_size: usize,
    /// Margem de clipping PPO/GRPO (`clip_eps > 0.0`).
    pub clip_eps: f64,
    /// Coeficiente de regularização KL contra a política de referência (`kl_coef >= 0.0`).
    pub kl_coef: f64,
    /// Teto máximo de divergência KL média antes de rejeição fail-closed.
    pub max_kl_divergence: f64,
    /// Épsilon numérico para normalização de vantagem relativa ao grupo.
    pub advantage_eps: f64,
}

impl Default for GrpoUpdateConfig {
    fn default() -> Self {
        Self {
            group_size: 4,
            clip_eps: 0.2,
            kl_coef: 0.04,
            max_kl_divergence: 0.50,
            advantage_eps: 1e-8,
        }
    }
}

/// Contrato de verificador determinístico de recompensas (RLVR) para rollouts
/// de raciocínio LLM.
///
/// Implementações devem ser determinísticas e fail-closed: saídas malformadas,
/// vazias ou divergentes da especificação devem produzir `verified = false` e
/// `reward = 0.0`.
pub trait RlvrVerifier {
    /// Identificador estável do verificador incluído na evidência criptográfica.
    fn verifier_id(&self) -> &str;

    /// Avalia um rollout individual e retorna recompensa verificável e digest.
    fn verify_rollout(&self, sample: &RolloutSample) -> RlvrVerificationResult;
}

/// Contrato de lote de rollouts agrupados por tarefa para cálculo de vantagem
/// relativa ao grupo (GRPO).
pub trait GroupRolloutBatch {
    /// Identificador numérico do grupo de rollouts.
    fn group_id(&self) -> u64;

    /// Identificador da tarefa de raciocínio avaliada pelo grupo.
    fn task_id(&self) -> &str;

    /// Amostras pertencentes ao grupo.
    fn samples(&self) -> &[RolloutSample];
}

/// Lote canônico de rollouts agrupados para atualização GRPO.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RlvrRolloutGroup {
    pub group_id: u64,
    pub task_id: String,
    pub samples: Vec<RolloutSample>,
}

/// Modo de verificação pré-deploy da política RL (AACA `A23` / `AACA-I7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RlPolicyVerificationMode {
    /// Prova formal vinculada a artefato verificável (deriva `FormallyVerified`).
    FormalProof,
    /// Limite probabilístico de alcance de estado inseguro (deriva `EmpiricallyValidated`).
    ProbabilisticBound,
}

impl RlPolicyVerificationMode {
    /// Identificador canônico de 1 byte para inclusão em pré-imagem criptográfica.
    pub fn canonical_tag(self) -> u8 {
        match self {
            Self::FormalProof => 1,
            Self::ProbabilisticBound => 2,
        }
    }
}

/// Estado epistêmico derivado exclusivamente de artefatos verificáveis (AACA `A23` / `AACA-I9`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RlvrEpistemicState {
    #[serde(rename = "UNVERIFIED")]
    Unverified,
    #[serde(rename = "EMPIRICALLY_VALIDATED")]
    EmpiricallyValidated,
    #[serde(rename = "FORMALLY_VERIFIED")]
    FormallyVerified,
}

impl RlvrEpistemicState {
    /// Representação textual canônica compatível com `AlgorithmCard` v1 (`AACA-I9`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unverified => "UNVERIFIED",
            Self::EmpiricallyValidated => "EMPIRICALLY_VALIDATED",
            Self::FormallyVerified => "FORMALLY_VERIFIED",
        }
    }
}

/// Vínculo canônico do `AlgorithmCard` AACA `A23` (`AACA-I8`, NFL explícito).
///
/// Exige `algorithm_id == "A23"` e declarações não vazias de `problem_class` e
/// `inductive_bias` (sem placeholders), incluídas na pré-imagem de `evidence_digest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RlvrAlgorithmCardBinding {
    pub algorithm_id: String,
    pub problem_class: String,
    pub inductive_bias: String,
}

impl RlvrAlgorithmCardBinding {
    /// Vínculo canônico padrão para o algoritmo AACA `A23` (Deep RL verificado).
    pub fn canonical_a23() -> Self {
        Self {
            algorithm_id: "A23".into(),
            problem_class:
                "Controle sequencial sob incerteza modelado como MDP com restrições de segurança"
                    .into(),
            inductive_bias:
                "Otimização de retorno acumulado sob escudo de verificação formal/probabilística"
                    .into(),
        }
    }
}

/// Entrada fechada do gate de verificação de política RL (`AACA` `A23` / `AACA-I7`, `AACA-I8`, `AACA-I9`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RlPolicyVerificationGateInput {
    /// Modo de verificação presente no artefato (`FormalProof` ou `ProbabilisticBound`).
    pub verification_mode: RlPolicyVerificationMode,
    /// Horizonte de verificação em passos (`> 0`).
    pub horizon_steps: u32,
    /// Probabilidade verificada/limitada de atingir estado inseguro em ppm (`0..=1_000_000`).
    pub unsafe_state_probability_ppm: u32,
    /// Limite máximo permitido de probabilidade de estado inseguro em ppm (`0..=1_000_000`).
    pub max_allowed_ppm: u32,
    /// Digest criptográfico não nulo do artefato de verificação (prova formal ou certificado probabilístico).
    pub artifact_digest: Digest32,
    /// Vínculo canônico do `AlgorithmCard` `A23` (`problem_class` + `inductive_bias`).
    pub algorithm_card: RlvrAlgorithmCardBinding,
    /// Estado epistêmico opcionalmente alegado; quando informado, é confrontado
    /// em modo fail-closed contra o estado derivado de `verification_mode` (`AACA-I9`).
    pub claimed_epistemic_state: Option<RlvrEpistemicState>,
}

const AACA_A23_ALGORITHM_ID: &str = "A23";
const MAX_PROBABILITY_PPM: u32 = 1_000_000;

fn is_blank_or_placeholder_aaca_field(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    matches!(
        trimmed.to_ascii_lowercase().as_str(),
        "todo"
            | "tbd"
            | "placeholder"
            | "none"
            | "null"
            | "n/a"
            | "na"
            | "unknown"
            | "default"
            | "fixme"
            | "wip"
            | "xxx"
            | "-"
            | "..."
    )
}

/// Valida em modo fail-closed o gate de verificação de política RL (`AACA` `A23`:
/// `AACA-I7`, `AACA-I8`, `AACA-I9`) e deriva o [`RlvrEpistemicState`] a partir do
/// artefato vinculado.
pub fn validate_rl_policy_verification_gate(
    rl_policy_gate: &RlPolicyVerificationGateInput,
) -> Result<RlvrEpistemicState, String> {
    if rl_policy_gate.horizon_steps == 0 {
        return Err("gate AACA-A23 fail-closed: horizon_steps deve ser > 0 (AACA-I7)".into());
    }
    if rl_policy_gate.max_allowed_ppm > MAX_PROBABILITY_PPM {
        return Err(format!(
            "gate AACA-A23 fail-closed: max_allowed_ppm ({}) excede 1_000_000 ppm (AACA-I7)",
            rl_policy_gate.max_allowed_ppm
        ));
    }
    if rl_policy_gate.unsafe_state_probability_ppm > MAX_PROBABILITY_PPM {
        return Err(format!(
            "gate AACA-A23 fail-closed: unsafe_state_probability_ppm ({}) excede 1_000_000 ppm (AACA-I7)",
            rl_policy_gate.unsafe_state_probability_ppm
        ));
    }
    if rl_policy_gate.unsafe_state_probability_ppm > rl_policy_gate.max_allowed_ppm {
        return Err(format!(
            "gate AACA-A23 fail-closed: unsafe_state_probability_ppm ({}) excedeu max_allowed_ppm ({}) (AACA-I7)",
            rl_policy_gate.unsafe_state_probability_ppm, rl_policy_gate.max_allowed_ppm
        ));
    }
    if rl_policy_gate.artifact_digest == Digest32::ZERO {
        return Err(
            "gate AACA-A23 fail-closed: artifact_digest nulo para verificação de política RL (AACA-I7)"
                .into(),
        );
    }
    if rl_policy_gate.algorithm_card.algorithm_id.trim() != AACA_A23_ALGORITHM_ID {
        return Err(format!(
            "gate AACA-A23 fail-closed: algorithm_id '{}' inválido; esperado \"A23\" (AACA-I8)",
            rl_policy_gate.algorithm_card.algorithm_id
        ));
    }
    if is_blank_or_placeholder_aaca_field(&rl_policy_gate.algorithm_card.problem_class) {
        return Err(
            "gate AACA-A23 fail-closed: problem_class ausente ou placeholder em RlvrAlgorithmCardBinding (AACA-I8)"
                .into(),
        );
    }
    if is_blank_or_placeholder_aaca_field(&rl_policy_gate.algorithm_card.inductive_bias) {
        return Err(
            "gate AACA-A23 fail-closed: inductive_bias ausente ou placeholder em RlvrAlgorithmCardBinding (AACA-I8)"
                .into(),
        );
    }

    let derived = match rl_policy_gate.verification_mode {
        RlPolicyVerificationMode::FormalProof => RlvrEpistemicState::FormallyVerified,
        RlPolicyVerificationMode::ProbabilisticBound => RlvrEpistemicState::EmpiricallyValidated,
    };

    if let Some(claimed) = rl_policy_gate.claimed_epistemic_state {
        if claimed != derived {
            return Err(format!(
                "gate AACA-A23 fail-closed: REJECTED_UNLABELED_CLAIM — epistemic_state alegado ({}) diverge do derivado ({}) para o artefato vinculado (AACA-I9)",
                claimed.as_str(),
                derived.as_str()
            ));
        }
    }

    Ok(derived)
}

/// Evidência auditável e fail-closed de uma atualização de política GRPO
/// submetida aos gates SMT/BFT e AACA `A23` do Dream-RSI.
///
/// Quando qualquer gate fail-closed bloqueia a promoção, `admitted` é `false`,
/// `policy_delta_bps` é `0`, `epistemic_state` é `Unverified` e nenhum estado
/// de política é mutado.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GrpoUpdateEvidence {
    pub group_id: u64,
    pub task_id: String,
    pub verifier_id: String,
    pub group_size: usize,
    pub verified_count: usize,
    pub rewards: Vec<f64>,
    pub advantages: Vec<f64>,
    pub mean_reward: f64,
    pub reward_std_dev: f64,
    pub mean_kl_divergence: f64,
    pub clipped_objective: f64,
    /// Delta de política proposto em basis points (`0` quando `!admitted`).
    pub policy_delta_bps: i64,
    pub admitted: bool,
    pub rejection_reason: Option<String>,
    /// Digest do `WorkerExecutionRecord` emitido pelo gate `META-G1..G3` quando ativo e aprovado.
    pub meta_ood_record_digest: Option<Digest32>,
    /// Digest BLAKE3 cobrindo rollouts, verificações, vantagens, gates SMT/BFT, `META-G1..G3` e contrato AACA `A23`.
    pub evidence_digest: Digest32,
    /// Estado epistêmico derivado do modo de verificação RL vinculado (`AACA-I9`).
    pub epistemic_state: RlvrEpistemicState,
    /// Rótulo epistêmico `τ` (`"DERIVADO"`).
    pub tau_label: String,
}

/// Relatório estatístico multi-seed de ablação ACAL do verificador RLVR
/// (regime acoplado vs. `lesion_reward_verifier(true)`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RlvrVerifierAblationReport {
    pub n_seeds: usize,
    pub coupled_stats: RegimeSummaryStats,
    pub verifier_lesioned_stats: RegimeSummaryStats,
    pub welch_t_verifier: f64,
    pub p_upper_verifier: f64,
    pub effect_margin_verifier: f64,
    pub falsification_passed: bool,
    pub tau_label: &'static str,
}

const RLVR_VERIFY_DOMAIN: &[u8] = b"AKG:LEARNING:DREAM-RSI:RLVR:VERIFY:v1\0";
const GRPO_EVIDENCE_DOMAIN: &[u8] = b"AKG:LEARNING:DREAM-RSI:GRPO:EVIDENCE:v1\0";
const RLVR_CAUSAL_FORECAST_DOMAIN: &[u8] = b"AKG:LEARNING:DREAM-RSI:RLVR-CAUSAL:v1\0";
const RL_POLICY_VERIFICATION_DOMAIN: &[u8] = b"AKG:LEARNING:DREAM-RSI:A23:RL-POLICY:v1\0";

impl GroupRolloutBatch for RlvrRolloutGroup {
    fn group_id(&self) -> u64 {
        self.group_id
    }

    fn task_id(&self) -> &str {
        &self.task_id
    }

    fn samples(&self) -> &[RolloutSample] {
        &self.samples
    }
}

/// Calcula vantagens relativas ao grupo (GRPO): `A_i = (r_i - média) / (desvio + eps)`.
///
/// Rejeita em modo fail-closed quando `eps` não é finito/positivo ou quando
/// qualquer recompensa é não-finita (`NaN`/`Inf`). Para grupos com variância
/// nula (`std < eps`), retorna vetor zerado preservando estabilidade numérica.
pub fn compute_grpo_group_advantages(
    rewards: &[f64],
    eps: f64,
) -> Result<Vec<f64>, CausalDreamRsiError> {
    if !eps.is_finite() || eps <= 0.0 {
        return Err(CausalDreamRsiError::InvalidConfig(
            "advantage_eps deve ser finito e > 0.0",
        ));
    }
    if rewards.is_empty() {
        return Ok(Vec::new());
    }
    if rewards.iter().any(|r| !r.is_finite()) {
        return Err(CausalDreamRsiError::InvalidConfig(
            "recompensas do grupo GRPO devem ser finitas",
        ));
    }
    let n = rewards.len() as f64;
    let mean = rewards.iter().sum::<f64>() / n;
    let var = rewards
        .iter()
        .map(|&r| {
            let d = r - mean;
            d * d
        })
        .sum::<f64>()
        / n;
    let std = var.sqrt();
    if std < eps {
        return Ok(vec![0.0; rewards.len()]);
    }
    Ok(rewards.iter().map(|&r| (r - mean) / (std + eps)).collect())
}

fn extract_canonical_answer(completion: &str) -> Option<&str> {
    let trimmed = completion.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(start) = trimmed.find("<answer>") {
        let rest = &trimmed[start + "<answer>".len()..];
        let end = rest.find("</answer>")?;
        let inner = rest[..end].trim();
        if inner.is_empty() {
            return None;
        }
        return Some(inner);
    }
    Some(trimmed)
}

/// Verificador determinístico RLVR por correspondência exata de resposta
/// (`<answer>...</answer>` ou saída normalizada) contra `expected_answer`.
#[derive(Debug, Clone)]
pub struct ExactMatchRlvrVerifier {
    id: String,
}

impl Default for ExactMatchRlvrVerifier {
    fn default() -> Self {
        Self::new("arkhe/rlvr-exact-match-v1")
    }
}

impl ExactMatchRlvrVerifier {
    pub fn new(id: impl Into<String>) -> Self {
        Self { id: id.into() }
    }
}

impl RlvrVerifier for ExactMatchRlvrVerifier {
    fn verifier_id(&self) -> &str {
        &self.id
    }

    fn verify_rollout(&self, sample: &RolloutSample) -> RlvrVerificationResult {
        let expected = sample
            .expected_answer
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let extracted = extract_canonical_answer(&sample.completion);

        let (verified, rejection_reason) = match (expected, extracted) {
            (None, _) => (
                false,
                Some("verificador RLVR fail-closed: expected_answer ausente ou vazio".into()),
            ),
            (_, None) => (
                false,
                Some(
                    "verificador RLVR fail-closed: completion vazio ou tag <answer> malformada"
                        .into(),
                ),
            ),
            (Some(exp), Some(got)) if exp == got => (true, None),
            (Some(_), Some(_)) => (
                false,
                Some("verificador RLVR fail-closed: resposta divergente da referência".into()),
            ),
        };

        let reward = if verified { 1.0 } else { 0.0 };
        let reward_bps: u16 = if verified { 10_000 } else { 0 };

        let mut preimage =
            Vec::with_capacity(self.id.len() + sample.task_id.len() + sample.completion.len() + 32);
        preimage.extend_from_slice(self.id.as_bytes());
        preimage.push(0);
        preimage.extend_from_slice(sample.task_id.as_bytes());
        preimage.push(0);
        preimage.extend_from_slice(&sample.group_id.to_be_bytes());
        preimage.extend_from_slice(&(sample.member_idx as u64).to_be_bytes());
        preimage.extend_from_slice(sample.completion.as_bytes());
        preimage.push(u8::from(verified));
        preimage.extend_from_slice(&reward_bps.to_be_bytes());

        let verification_digest = Digest32::blake3(RLVR_VERIFY_DOMAIN, &preimage);

        RlvrVerificationResult {
            verified,
            reward,
            reward_bps,
            verification_digest,
            rejection_reason,
        }
    }
}

/// Resultado discreto do portão constitucional (`Φ_C` Gap-1 + Camada 0 não-predatória)
/// avaliado no ciclo Dream-RSI (`VerifiableRewardEnvironment`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DreamRsiConstitutionalVerdict {
    /// Veredito discreto da banda `0.577350 < Φ_C <= 0.999900`.
    pub phi_c_verdict: PhiCBoundaryVerdict,
    /// Resultado da verificação ética não-predatória ancorada em `CONSTITUTION-v1.json`.
    pub non_predatory: NonPredatoryCheckResult,
    /// Veredito combinado fail-closed (`Pass` somente se ambos forem `Pass`).
    pub combined_verdict: PhiCBoundaryVerdict,
    /// Código discreto de rejeição quando `combined_verdict` é bloqueante.
    pub rejection_code: Option<String>,
}

/// Ambiente RLVR/GRPO integrado ao loop causal Dream-RSI com gates fail-closed
/// SMT/BFT (`validate_causal_dream_rsi_gates`) e hooks de ablação ACAL.
///
/// Todos os resultados são classificados como `τ = "DERIVADO"`. Nenhuma
/// mutação de política ocorre se qualquer gate SMT, BFT, KL, constitucional
/// (`Φ_C` Gap-1 / Camada 0) ou de verificador rejeitar a atualização.
#[derive(Debug, Clone)]
pub struct VerifiableRewardEnvironment<V: RlvrVerifier> {
    verifier: V,
    config: GrpoUpdateConfig,
    causal_loop: DeterministicCausalDreamRsiLoop,
    verifier_lesioned: bool,
    admitted_policy_updates: u64,
    policy_score_bps: i64,
    last_evidence_digest: Digest32,
    rl_policy_gate: Option<RlPolicyVerificationGateInput>,
    meta_ood_gate: Option<(OodAdaptationRequest, MetaLearningGateConfig)>,
    constitution_anchor: Result<Camada0ConstitutionAnchor, String>,
    constitutional_gate: Option<ConstitutionalTransitionCheck>,
    last_phi_c_verdict: PhiCBoundaryVerdict,
    last_constitutional_verdict: Option<DreamRsiConstitutionalVerdict>,
}

impl<V: RlvrVerifier> VerifiableRewardEnvironment<V> {
    pub fn new(verifier: V, config: GrpoUpdateConfig) -> Self {
        Self {
            verifier,
            config,
            causal_loop: DeterministicCausalDreamRsiLoop::new(),
            verifier_lesioned: false,
            admitted_policy_updates: 0,
            policy_score_bps: 5_000,
            last_evidence_digest: Digest32::ZERO,
            rl_policy_gate: None,
            meta_ood_gate: None,
            constitution_anchor: Camada0ConstitutionAnchor::embedded(),
            constitutional_gate: None,
            last_phi_c_verdict: PhiCBoundaryVerdict::Inconclusive,
            last_constitutional_verdict: None,
        }
    }

    pub fn with_default_config(verifier: V) -> Self {
        Self::new(verifier, GrpoUpdateConfig::default())
    }

    /// Configura o contrato constitucional (`Φ_C` Gap-1 + efeito declarado na Camada 0)
    /// aplicado em modo fail-closed em [`Self::evaluate_and_gate_update`] e
    /// [`CausalDreamRsiLoop::run_step`].
    pub fn set_constitutional_gate(&mut self, gate: Option<ConstitutionalTransitionCheck>) {
        self.constitutional_gate = gate;
    }

    /// Configura o contrato constitucional (`Φ_C` Gap-1 + Camada 0) em estilo builder.
    #[must_use]
    pub fn with_constitutional_gate(mut self, gate: ConstitutionalTransitionCheck) -> Self {
        self.constitutional_gate = Some(gate);
        self
    }

    /// Retorna o contrato constitucional atualmente acoplado a este ambiente.
    #[must_use]
    pub fn constitutional_gate(&self) -> Option<&ConstitutionalTransitionCheck> {
        self.constitutional_gate.as_ref()
    }

    /// Retorna a âncora constitucional Camada 0 carregada neste ambiente.
    pub fn constitution_anchor(&self) -> Result<&Camada0ConstitutionAnchor, &str> {
        self.constitution_anchor.as_ref().map_err(String::as_str)
    }

    /// Retorna o último veredito discreto [`PhiCBoundaryVerdict`] avaliado pelo ambiente.
    #[must_use]
    pub fn last_phi_c_verdict(&self) -> PhiCBoundaryVerdict {
        self.last_phi_c_verdict
    }

    /// Retorna o último veredito constitucional completo avaliado pelo ambiente.
    #[must_use]
    pub fn last_constitutional_verdict(&self) -> Option<&DreamRsiConstitutionalVerdict> {
        self.last_constitutional_verdict.as_ref()
    }

    /// Avalia e submete uma atualização GRPO com um [`ConstitutionalTransitionCheck`]
    /// explícito para esta chamada, preservando o contrato constitucional previamente configurado.
    pub fn evaluate_and_gate_update_constitutional<B: GroupRolloutBatch>(
        &mut self,
        batch: &B,
        smt_gate: &SmtCertificationGateInput,
        bft_gate: &BftAdmissionGateInput,
        rl_policy_gate: &RlPolicyVerificationGateInput,
        constitutional_check: &ConstitutionalTransitionCheck,
    ) -> Result<GrpoUpdateEvidence, CausalDreamRsiError> {
        let prev = self
            .constitutional_gate
            .replace(constitutional_check.clone());
        let result = self.evaluate_and_gate_update(batch, smt_gate, bft_gate, rl_policy_gate);
        self.constitutional_gate = prev;
        result
    }

    /// Configura um gate explícito de verificação de política RL (`AACA` `A23`)
    /// para os passos executados via [`CausalDreamRsiLoop::run_step`].
    pub fn set_rl_policy_gate(&mut self, gate: Option<RlPolicyVerificationGateInput>) {
        self.rl_policy_gate = gate;
    }

    /// Configura os portões causais de meta-learning OOD (`META-G1..G3`)
    /// aplicados em modo fail-closed em [`Self::evaluate_and_gate_update`].
    pub fn set_meta_ood_gate(
        &mut self,
        gate: Option<(OodAdaptationRequest, MetaLearningGateConfig)>,
    ) {
        self.meta_ood_gate = gate;
    }

    /// Ativa ou desativa a lesão no verificador de recompensas RLVR (protocolo ACAL).
    pub fn lesion_reward_verifier(&mut self, lesioned: bool) {
        self.verifier_lesioned = lesioned;
    }

    /// Indica se o verificador de recompensas RLVR está atualmente lesionado.
    pub fn is_reward_verifier_lesioned(&self) -> bool {
        self.verifier_lesioned
    }

    /// Total de atualizações de política GRPO efetivamente admitidas pelos gates.
    pub fn admitted_policy_updates(&self) -> u64 {
        self.admitted_policy_updates
    }

    /// Pontuação acumulada da política interna em basis points (`0..=10_000`).
    pub fn policy_score_bps(&self) -> i64 {
        self.policy_score_bps
    }

    /// Último digest de evidência GRPO admitido.
    pub fn last_evidence_digest(&self) -> Digest32 {
        self.last_evidence_digest
    }

    /// Configuração GRPO ativa neste ambiente.
    pub fn config(&self) -> &GrpoUpdateConfig {
        &self.config
    }

    fn validate_config(&self) -> Result<(), CausalDreamRsiError> {
        if self.config.group_size < 2 {
            return Err(CausalDreamRsiError::InvalidConfig(
                "group_size deve ser >= 2 para cálculo de vantagem relativa GRPO",
            ));
        }
        if !self.config.clip_eps.is_finite() || self.config.clip_eps <= 0.0 {
            return Err(CausalDreamRsiError::InvalidConfig(
                "clip_eps deve ser finito e > 0.0",
            ));
        }
        if !self.config.kl_coef.is_finite() || self.config.kl_coef < 0.0 {
            return Err(CausalDreamRsiError::InvalidConfig(
                "kl_coef deve ser finito e >= 0.0",
            ));
        }
        if !self.config.max_kl_divergence.is_finite() || self.config.max_kl_divergence <= 0.0 {
            return Err(CausalDreamRsiError::InvalidConfig(
                "max_kl_divergence deve ser finito e > 0.0",
            ));
        }
        if !self.config.advantage_eps.is_finite() || self.config.advantage_eps <= 0.0 {
            return Err(CausalDreamRsiError::InvalidConfig(
                "advantage_eps deve ser finito e > 0.0",
            ));
        }
        Ok(())
    }

    fn rejected_evidence<B: GroupRolloutBatch>(
        &self,
        batch: &B,
        reason: String,
    ) -> GrpoUpdateEvidence {
        GrpoUpdateEvidence {
            group_id: batch.group_id(),
            task_id: batch.task_id().to_owned(),
            verifier_id: self.verifier.verifier_id().to_owned(),
            group_size: batch.samples().len(),
            verified_count: 0,
            rewards: Vec::new(),
            advantages: Vec::new(),
            mean_reward: 0.0,
            reward_std_dev: 0.0,
            mean_kl_divergence: 0.0,
            clipped_objective: 0.0,
            policy_delta_bps: 0,
            admitted: false,
            rejection_reason: Some(reason),
            meta_ood_record_digest: None,
            evidence_digest: Digest32::ZERO,
            epistemic_state: RlvrEpistemicState::Unverified,
            tau_label: CAUSAL_DREAM_RSI_TAU_DERIVADO.to_owned(),
        }
    }

    fn enforce_constitutional_boundary(
        &mut self,
        task_id: &str,
    ) -> Result<DreamRsiConstitutionalVerdict, String> {
        let anchor = match &self.constitution_anchor {
            Ok(anchor) => anchor.clone(),
            Err(err) => {
                let non_predatory = NonPredatoryCheckResult {
                    verdict: PhiCBoundaryVerdict::Inconclusive,
                    constitution_policy_id: "arkhe-constitution".to_string(),
                    constitution_sha256: String::new(),
                    violation: Some(NonPredatoryViolation::InvalidConstitutionAnchor(
                        err.clone(),
                    )),
                };
                self.last_phi_c_verdict = PhiCBoundaryVerdict::Inconclusive;
                self.last_constitutional_verdict = Some(DreamRsiConstitutionalVerdict {
                    phi_c_verdict: PhiCBoundaryVerdict::Inconclusive,
                    non_predatory,
                    combined_verdict: PhiCBoundaryVerdict::Inconclusive,
                    rejection_code: Some(REJECTED_PHI_C_INCONCLUSIVE.to_string()),
                });
                return Err(format!(
                    "gate constitucional fail-closed ({REJECTED_PHI_C_INCONCLUSIVE}): âncora Camada 0 indisponível: {err}"
                ));
            }
        };

        // Verificação incondicional contra decisões reservadas ao fundador ou padrões predatórios
        // em task_id e verifier_id.
        if let Some(violation) = anchor
            .find_reserved_or_predatory_violation(task_id)
            .or_else(|| anchor.find_reserved_or_predatory_violation(self.verifier.verifier_id()))
        {
            let non_predatory = NonPredatoryCheckResult {
                verdict: PhiCBoundaryVerdict::Fail,
                constitution_policy_id: anchor.policy_id.clone(),
                constitution_sha256: anchor.sha256.clone(),
                violation: Some(violation.clone()),
            };
            self.last_phi_c_verdict = PhiCBoundaryVerdict::Fail;
            self.last_constitutional_verdict = Some(DreamRsiConstitutionalVerdict {
                phi_c_verdict: PhiCBoundaryVerdict::Fail,
                non_predatory,
                combined_verdict: PhiCBoundaryVerdict::Fail,
                rejection_code: Some(REJECTED_NON_PREDATORY_VIOLATION.to_string()),
            });
            return Err(format!(
                "gate constitucional fail-closed ({REJECTED_NON_PREDATORY_VIOLATION}): violação não-predatória Camada 0 em contexto Dream-RSI: {violation:?}"
            ));
        }

        let Some(check) = self.constitutional_gate.clone() else {
            let non_predatory = NonPredatoryCheckResult {
                verdict: PhiCBoundaryVerdict::Inconclusive,
                constitution_policy_id: anchor.policy_id,
                constitution_sha256: anchor.sha256,
                violation: None,
            };
            self.last_phi_c_verdict = PhiCBoundaryVerdict::Inconclusive;
            self.last_constitutional_verdict = Some(DreamRsiConstitutionalVerdict {
                phi_c_verdict: PhiCBoundaryVerdict::Inconclusive,
                non_predatory,
                combined_verdict: PhiCBoundaryVerdict::Inconclusive,
                rejection_code: Some(REJECTED_PHI_C_INCONCLUSIVE.to_string()),
            });
            return Err(format!(
                "gate constitucional fail-closed ({REJECTED_PHI_C_INCONCLUSIVE}): ConstitutionalTransitionCheck obrigatório ausente no ciclo Dream-RSI"
            ));
        };

        let phi_c_verdict = self.evaluate_phi_c(check.phi_c);
        let non_predatory =
            self.check_non_predatory(&check.declared_effect, check.target_scope.as_deref());
        let combined_verdict = self.evaluate_transition(&check);
        self.last_phi_c_verdict = combined_verdict;

        if phi_c_verdict != PhiCBoundaryVerdict::Pass {
            let code = match phi_c_verdict {
                PhiCBoundaryVerdict::Fail => REJECTED_PHI_C_OUT_OF_BAND,
                PhiCBoundaryVerdict::Inconclusive => REJECTED_PHI_C_INCONCLUSIVE,
                PhiCBoundaryVerdict::Pass => unreachable!(),
            };
            self.last_constitutional_verdict = Some(DreamRsiConstitutionalVerdict {
                phi_c_verdict,
                non_predatory,
                combined_verdict,
                rejection_code: Some(code.to_string()),
            });
            return Err(format!(
                "gate constitucional fail-closed ({code}): Φ_C={:?} fora da banda Gap-1 ({GAP1_LOWER} < Φ_C <= {GAP1_UPPER})",
                check.phi_c
            ));
        }

        if non_predatory.verdict != PhiCBoundaryVerdict::Pass {
            let code = match non_predatory.verdict {
                PhiCBoundaryVerdict::Fail => REJECTED_NON_PREDATORY_VIOLATION,
                PhiCBoundaryVerdict::Inconclusive => REJECTED_PHI_C_INCONCLUSIVE,
                PhiCBoundaryVerdict::Pass => unreachable!(),
            };
            let violation_dbg = format!("{:?}", non_predatory.violation);
            self.last_constitutional_verdict = Some(DreamRsiConstitutionalVerdict {
                phi_c_verdict,
                non_predatory,
                combined_verdict,
                rejection_code: Some(code.to_string()),
            });
            return Err(format!(
                "gate constitucional fail-closed ({code}): checagem ética não-predatória Camada 0 falhou ({violation_dbg})"
            ));
        }

        let verdict = DreamRsiConstitutionalVerdict {
            phi_c_verdict,
            non_predatory,
            combined_verdict,
            rejection_code: None,
        };
        self.last_constitutional_verdict = Some(verdict.clone());
        Ok(verdict)
    }

    /// Avalia um lote de rollouts agrupados com o [`RlvrVerifier`], calcula
    /// vantagens relativas GRPO e submete a atualização aos gates fail-closed
    /// SMT/BFT (`validate_causal_dream_rsi_gates`), AACA `A23`
    /// (`validate_rl_policy_verification_gate`), constitucional (`Φ_C` Gap-1 + Camada 0)
    /// e teto de divergência KL.
    ///
    /// Em caso de rejeição por qualquer gate, retorna `admitted = false`,
    /// `policy_delta_bps = 0`, `epistemic_state = Unverified` e **não muta**
    /// o estado interno.
    pub fn evaluate_and_gate_update<B: GroupRolloutBatch>(
        &mut self,
        batch: &B,
        smt_gate: &SmtCertificationGateInput,
        bft_gate: &BftAdmissionGateInput,
        rl_policy_gate: &RlPolicyVerificationGateInput,
    ) -> Result<GrpoUpdateEvidence, CausalDreamRsiError> {
        self.validate_config()?;

        if let Some(reason) = validate_causal_dream_rsi_gates(smt_gate, bft_gate) {
            return Ok(self.rejected_evidence(batch, reason));
        }

        let epistemic_state = match validate_rl_policy_verification_gate(rl_policy_gate) {
            Ok(state) => state,
            Err(reason) => return Ok(self.rejected_evidence(batch, reason)),
        };

        let constitutional_verdict = match self.enforce_constitutional_boundary(batch.task_id()) {
            Ok(verdict) => verdict,
            Err(reason) => return Ok(self.rejected_evidence(batch, reason)),
        };

        let meta_ood_record_digest = if let Some((ref meta_req, ref meta_cfg)) = self.meta_ood_gate
        {
            match evaluate_meta_learning_ood_gates(meta_req, meta_cfg) {
                Ok((outcome, _)) => Some(outcome.worker_record_digest),
                Err(err) => {
                    return Ok(self
                        .rejected_evidence(batch, format!("gate META-G1..G3 fail-closed: {err}")));
                }
            }
        } else {
            None
        };

        if self.verifier.verifier_id().trim().is_empty() {
            return Ok(
                self.rejected_evidence(batch, "gate RLVR fail-closed: verifier_id vazio".into())
            );
        }

        if batch.task_id().trim().is_empty() {
            return Ok(self
                .rejected_evidence(batch, "gate GRPO fail-closed: task_id do lote vazio".into()));
        }

        let samples = batch.samples();
        if samples.len() < self.config.group_size {
            return Ok(self.rejected_evidence(
                batch,
                format!(
                    "gate GRPO fail-closed: tamanho do grupo insuficiente ({} < {})",
                    samples.len(),
                    self.config.group_size
                ),
            ));
        }

        let mut rewards = Vec::with_capacity(samples.len());
        let mut verification_digests = Vec::with_capacity(samples.len());
        let mut verified_count = 0usize;
        let mut kl_sum = 0.0f64;

        for sample in samples {
            if !sample.policy_logprob.is_finite() || !sample.ref_logprob.is_finite() {
                return Ok(self.rejected_evidence(
                    batch,
                    "gate GRPO fail-closed: log-probabilidades não finitas no rollout".into(),
                ));
            }
            kl_sum += (sample.policy_logprob - sample.ref_logprob).abs();

            if self.verifier_lesioned {
                // Lesão ACAL explícita: sinal do verificador colapsado para constante neutra.
                rewards.push(0.5);
                verification_digests.push(Digest32::ZERO);
            } else {
                let res = self.verifier.verify_rollout(sample);
                if !res.reward.is_finite() || res.reward < 0.0 || res.reward > 1.0 {
                    return Ok(self.rejected_evidence(
                        batch,
                        "gate RLVR fail-closed: recompensa fora do intervalo [0.0, 1.0]".into(),
                    ));
                }
                if res.verified && res.verification_digest == Digest32::ZERO {
                    return Ok(self.rejected_evidence(
                        batch,
                        "gate RLVR fail-closed: verification_digest nulo para rollout verificado"
                            .into(),
                    ));
                }
                if res.verified {
                    verified_count += 1;
                }
                rewards.push(res.reward);
                verification_digests.push(res.verification_digest);
            }
        }

        let n = samples.len() as f64;
        let mean_kl_divergence = kl_sum / n;
        if !mean_kl_divergence.is_finite() || mean_kl_divergence > self.config.max_kl_divergence {
            return Ok(self.rejected_evidence(
                batch,
                format!(
                    "gate GRPO fail-closed: divergência KL média ({mean_kl_divergence:.4}) excedeu o teto ({:.4})",
                    self.config.max_kl_divergence
                ),
            ));
        }

        let advantages = compute_grpo_group_advantages(&rewards, self.config.advantage_eps)?;
        let mean_reward = rewards.iter().sum::<f64>() / n;
        let var_reward = rewards
            .iter()
            .map(|&r| {
                let d = r - mean_reward;
                d * d
            })
            .sum::<f64>()
            / n;
        let reward_std_dev = var_reward.sqrt();

        let low = 1.0 - self.config.clip_eps;
        let high = 1.0 + self.config.clip_eps;
        let mut surrogate_sum = 0.0f64;
        for (sample, &adv) in samples.iter().zip(advantages.iter()) {
            let log_ratio = (sample.policy_logprob - sample.ref_logprob).clamp(-10.0, 10.0);
            let ratio = log_ratio.exp();
            let unclipped = ratio * adv;
            let clipped = ratio.clamp(low, high) * adv;
            surrogate_sum += unclipped.min(clipped);
        }
        let clipped_objective = (surrogate_sum / n) - self.config.kl_coef * mean_kl_divergence;

        let policy_delta_bps = if self.verifier_lesioned || verified_count == 0 {
            0
        } else {
            let verified_ratio = (verified_count as f64) / n;
            let raw_delta = (verified_ratio * 250.0 + clipped_objective * 100.0).round() as i64;
            raw_delta.clamp(-500, 500)
        };

        let algo_id = rl_policy_gate.algorithm_card.algorithm_id.trim();
        let problem_class = rl_policy_gate.algorithm_card.problem_class.trim();
        let inductive_bias = rl_policy_gate.algorithm_card.inductive_bias.trim();
        let epistemic_label = epistemic_state.as_str();

        let mut preimage = Vec::with_capacity(
            289 + batch.task_id().len()
                + self.verifier.verifier_id().len()
                + algo_id.len()
                + problem_class.len()
                + inductive_bias.len()
                + epistemic_label.len()
                + verification_digests.len() * 32,
        );
        preimage.extend_from_slice(&batch.group_id().to_be_bytes());
        preimage.extend_from_slice(batch.task_id().as_bytes());
        preimage.push(0);
        preimage.extend_from_slice(self.verifier.verifier_id().as_bytes());
        preimage.push(0);
        preimage.extend_from_slice(&smt_gate.checkpoint_blake3.0);
        preimage.extend_from_slice(&bft_gate.rsi_evidence_digest.0);
        preimage.extend_from_slice(&bft_gate.proposal_id.0);
        preimage.push(rl_policy_gate.verification_mode.canonical_tag());
        preimage.extend_from_slice(&rl_policy_gate.horizon_steps.to_be_bytes());
        preimage.extend_from_slice(&rl_policy_gate.unsafe_state_probability_ppm.to_be_bytes());
        preimage.extend_from_slice(&rl_policy_gate.max_allowed_ppm.to_be_bytes());
        preimage.extend_from_slice(&rl_policy_gate.artifact_digest.0);
        preimage.extend_from_slice(algo_id.as_bytes());
        preimage.push(0);
        preimage.extend_from_slice(problem_class.as_bytes());
        preimage.push(0);
        preimage.extend_from_slice(inductive_bias.as_bytes());
        preimage.push(0);
        preimage.extend_from_slice(epistemic_label.as_bytes());
        preimage.push(0);
        preimage.extend_from_slice(&(verified_count as u64).to_be_bytes());
        preimage.extend_from_slice(&policy_delta_bps.to_be_bytes());
        preimage.extend_from_slice(
            constitutional_verdict
                .non_predatory
                .constitution_sha256
                .as_bytes(),
        );
        preimage.push(0);
        match meta_ood_record_digest {
            Some(digest) => {
                preimage.push(1);
                preimage.extend_from_slice(&digest.0);
            }
            None => {
                preimage.push(0);
            }
        }
        for d in &verification_digests {
            preimage.extend_from_slice(&d.0);
        }
        let evidence_digest = Digest32::blake3(GRPO_EVIDENCE_DOMAIN, &preimage);

        self.admitted_policy_updates = self.admitted_policy_updates.saturating_add(1);
        self.policy_score_bps = (self.policy_score_bps + policy_delta_bps).clamp(0, 10_000);
        self.last_evidence_digest = evidence_digest;

        Ok(GrpoUpdateEvidence {
            group_id: batch.group_id(),
            task_id: batch.task_id().to_owned(),
            verifier_id: self.verifier.verifier_id().to_owned(),
            group_size: samples.len(),
            verified_count,
            rewards,
            advantages,
            mean_reward,
            reward_std_dev,
            mean_kl_divergence,
            clipped_objective,
            policy_delta_bps,
            admitted: true,
            rejection_reason: None,
            meta_ood_record_digest,
            evidence_digest,
            epistemic_state,
            tau_label: CAUSAL_DREAM_RSI_TAU_DERIVADO.to_owned(),
        })
    }

    /// Gera um grupo determinístico de rollouts de raciocínio LLM para uma seed.
    pub fn generate_deterministic_group(&self, seed: u64) -> RlvrRolloutGroup {
        let group_size = self.config.group_size.max(2);
        let expected = format!("arf-invariant-{}", (seed % 7) + 1);
        let task_id = format!("rlvr-reasoning-seed-{seed}");
        let mut samples = Vec::with_capacity(group_size);

        for member_idx in 0..group_size {
            let mix = splitmix64_causal(seed ^ ((member_idx as u64).wrapping_mul(0x9e37_79b9)));
            // Garante variância intra-grupo (ao menos um rollout correto e um incorreto).
            let is_correct = if member_idx == 0 {
                true
            } else if member_idx == group_size - 1 {
                false
            } else {
                (mix & 1) == 0
            };
            let completion = if is_correct {
                format!("raciocínio passo a passo -> <answer>{expected}</answer>")
            } else {
                format!(
                    "raciocínio inconsistente -> <answer>wrong-{}</answer>",
                    mix % 97
                )
            };
            let delta_lp = if is_correct {
                0.08 + ((mix % 7) as f64) * 0.01
            } else {
                -0.06 - ((mix % 5) as f64) * 0.01
            };
            let ref_logprob = -1.20;
            let policy_logprob = ref_logprob + delta_lp;

            samples.push(RolloutSample {
                task_id: task_id.clone(),
                group_id: seed,
                member_idx,
                prompt: format!("Resolva invariante quadrático para seed={seed}"),
                completion,
                expected_answer: Some(expected.clone()),
                policy_logprob,
                ref_logprob,
            });
        }

        RlvrRolloutGroup {
            group_id: seed,
            task_id,
            samples,
        }
    }

    /// Executa ablação estatística ACAL multi-seed (`n >= 20`) especificamente
    /// para o verificador RLVR (`lesion_reward_verifier(false)` vs. `true`).
    pub fn run_verifier_acal_ablation(
        &mut self,
        config: &CausalDreamRsiConfig,
        smt_gate: &SmtCertificationGateInput,
        bft_gate: &BftAdmissionGateInput,
    ) -> Result<RlvrVerifierAblationReport, CausalDreamRsiError> {
        if config.n_seeds < MIN_CAUSAL_DREAM_RSI_SEEDS {
            return Err(CausalDreamRsiError::InsufficientSeeds {
                observed: config.n_seeds,
                required: MIN_CAUSAL_DREAM_RSI_SEEDS,
            });
        }
        if !config.min_welch_t.is_finite() || config.min_welch_t <= 0.0 {
            return Err(CausalDreamRsiError::InvalidConfig(
                "min_welch_t deve ser finito e > 0.0",
            ));
        }
        if !config.min_effect_margin.is_finite() || config.min_effect_margin <= 0.0 {
            return Err(CausalDreamRsiError::InvalidConfig(
                "min_effect_margin deve ser finito e > 0.0",
            ));
        }
        if let Some(reason) = validate_causal_dream_rsi_gates(smt_gate, bft_gate) {
            return Err(CausalDreamRsiError::GateRejected(reason));
        }

        let prev_verifier = self.verifier_lesioned;
        let prev_causal = self.is_causal_model_lesioned();
        let prev_consolidation = self.is_dream_consolidation_lesioned();

        let mut run_regime =
            |lesion_verifier: bool| -> Result<RegimeSummaryStats, CausalDreamRsiError> {
                self.lesion_causal_model(false);
                self.lesion_dream_consolidation(false);
                self.lesion_reward_verifier(lesion_verifier);

                let mut retentions = Vec::with_capacity(config.n_seeds);
                let mut transfers = Vec::with_capacity(config.n_seeds);
                let mut combined = Vec::with_capacity(config.n_seeds);

                for seed_idx in 0..config.n_seeds {
                    let seed = 2_000u64.wrapping_add(seed_idx as u64);
                    let outcome = self.run_step(seed, smt_gate, bft_gate)?;
                    if !outcome.admitted {
                        return Err(CausalDreamRsiError::GateRejected(
                            outcome
                                .rejection_reason
                                .unwrap_or_else(|| "passo RLVR rejeitado durante ablação".into()),
                        ));
                    }
                    retentions.push(outcome.retention_score);
                    transfers.push(outcome.transfer_score);
                    combined.push(0.5 * (outcome.retention_score + outcome.transfer_score));
                }
                summarize_regime(&retentions, &transfers, &combined)
            };

        let coupled_res = run_regime(false);
        let lesioned_res = coupled_res.as_ref().ok().map(|_| run_regime(true));

        self.lesion_reward_verifier(prev_verifier);
        self.lesion_causal_model(prev_causal);
        self.lesion_dream_consolidation(prev_consolidation);

        let coupled_stats = coupled_res?;
        let verifier_lesioned_stats = lesioned_res.expect("regime lesionado executado")?;

        let (welch_t_verifier, p_upper_verifier, effect_margin_verifier) =
            compute_welch_separation(&coupled_stats, &verifier_lesioned_stats);

        let falsification_passed = welch_t_verifier >= config.min_welch_t
            && p_upper_verifier < 0.05
            && effect_margin_verifier >= config.min_effect_margin;

        Ok(RlvrVerifierAblationReport {
            n_seeds: config.n_seeds,
            coupled_stats,
            verifier_lesioned_stats,
            welch_t_verifier,
            p_upper_verifier,
            effect_margin_verifier,
            falsification_passed,
            tau_label: CAUSAL_DREAM_RSI_TAU_DERIVADO,
        })
    }
}

impl<V: RlvrVerifier> PhiCBoundaryEvaluator for VerifiableRewardEnvironment<V> {
    fn evaluate_phi_c(&self, phi_c: Option<f64>) -> PhiCBoundaryVerdict {
        evaluate_phi_c_boundary(phi_c)
    }

    fn check_non_predatory(
        &self,
        declared_effect: &str,
        target_scope: Option<&str>,
    ) -> NonPredatoryCheckResult {
        match &self.constitution_anchor {
            Ok(anchor) => anchor.check_non_predatory(declared_effect, target_scope),
            Err(err) => NonPredatoryCheckResult {
                verdict: PhiCBoundaryVerdict::Inconclusive,
                constitution_policy_id: "arkhe-constitution".to_string(),
                constitution_sha256: String::new(),
                violation: Some(NonPredatoryViolation::InvalidConstitutionAnchor(
                    err.clone(),
                )),
            },
        }
    }

    fn evaluate_transition(&self, check: &ConstitutionalTransitionCheck) -> PhiCBoundaryVerdict {
        let phi_verdict = self.evaluate_phi_c(check.phi_c);
        let non_predatory =
            self.check_non_predatory(&check.declared_effect, check.target_scope.as_deref());
        let jurisdiction_verdict = match check.target_jurisdiction.as_deref() {
            None => PhiCBoundaryVerdict::Pass,
            Some(jurisdiction) => match &self.constitution_anchor {
                Ok(anchor) => match anchor.check_jurisdiction(jurisdiction) {
                    Ok(()) => PhiCBoundaryVerdict::Pass,
                    Err(_) => PhiCBoundaryVerdict::Fail,
                },
                Err(_) => PhiCBoundaryVerdict::Inconclusive,
            },
        };
        match (phi_verdict, non_predatory.verdict, jurisdiction_verdict) {
            (PhiCBoundaryVerdict::Pass, PhiCBoundaryVerdict::Pass, PhiCBoundaryVerdict::Pass) => {
                PhiCBoundaryVerdict::Pass
            }
            (PhiCBoundaryVerdict::Fail, _, _)
            | (_, PhiCBoundaryVerdict::Fail, _)
            | (_, _, PhiCBoundaryVerdict::Fail) => PhiCBoundaryVerdict::Fail,
            (PhiCBoundaryVerdict::Inconclusive, _, _)
            | (_, PhiCBoundaryVerdict::Inconclusive, _)
            | (_, _, PhiCBoundaryVerdict::Inconclusive) => PhiCBoundaryVerdict::Inconclusive,
        }
    }
}

impl<V: RlvrVerifier> CausalDreamRsiLoop for VerifiableRewardEnvironment<V> {
    fn lesion_causal_model(&mut self, lesioned: bool) {
        self.causal_loop.lesion_causal_model(lesioned);
    }

    fn lesion_dream_consolidation(&mut self, lesioned: bool) {
        self.causal_loop.lesion_dream_consolidation(lesioned);
    }

    fn is_causal_model_lesioned(&self) -> bool {
        self.causal_loop.is_causal_model_lesioned()
    }

    fn is_dream_consolidation_lesioned(&self) -> bool {
        self.causal_loop.is_dream_consolidation_lesioned()
    }

    fn admitted_promotions(&self) -> u64 {
        self.causal_loop.admitted_promotions()
    }

    fn run_step(
        &mut self,
        seed: u64,
        smt_gate: &SmtCertificationGateInput,
        bft_gate: &BftAdmissionGateInput,
    ) -> Result<CausalDreamRsiStepOutcome, CausalDreamRsiError> {
        if let Some(reason) = validate_causal_dream_rsi_gates(smt_gate, bft_gate) {
            return Ok(CausalDreamRsiStepOutcome {
                admitted: false,
                rejection_reason: Some(reason),
                causal_forecast_digest: Digest32::ZERO,
                retention_score: 0.0,
                transfer_score: 0.0,
                tau_label: CAUSAL_DREAM_RSI_TAU_DERIVADO,
            });
        }

        let group = self.generate_deterministic_group(seed);
        let rl_policy_gate =
            self.rl_policy_gate
                .clone()
                .unwrap_or_else(|| RlPolicyVerificationGateInput {
                    verification_mode: RlPolicyVerificationMode::ProbabilisticBound,
                    horizon_steps: self.config.group_size.max(1) as u32,
                    unsafe_state_probability_ppm: 0,
                    max_allowed_ppm: 1_000,
                    artifact_digest: Digest32::blake3(
                        RL_POLICY_VERIFICATION_DOMAIN,
                        &smt_gate.checkpoint_blake3.0,
                    ),
                    algorithm_card: RlvrAlgorithmCardBinding::canonical_a23(),
                    claimed_epistemic_state: None,
                });
        let grpo_evidence =
            self.evaluate_and_gate_update(&group, smt_gate, bft_gate, &rl_policy_gate)?;
        if !grpo_evidence.admitted {
            return Ok(CausalDreamRsiStepOutcome {
                admitted: false,
                rejection_reason: grpo_evidence.rejection_reason,
                causal_forecast_digest: Digest32::ZERO,
                retention_score: 0.0,
                transfer_score: 0.0,
                tau_label: CAUSAL_DREAM_RSI_TAU_DERIVADO,
            });
        }

        let causal_outcome = self.causal_loop.run_step(seed, smt_gate, bft_gate)?;
        if !causal_outcome.admitted {
            return Ok(causal_outcome);
        }

        // Quando o verificador RLVR está acoplado e produz sinal com variância positiva,
        // a vantagem relativa ao grupo contribui para transfer/retention; sob lesão ou
        // verificador sem sinal (variância nula), o ganho RLVR colapsa e degrada o passo.
        let has_verified_signal = !self.verifier_lesioned
            && grpo_evidence.verified_count > 0
            && grpo_evidence.reward_std_dev > self.config.advantage_eps;
        let rlvr_modifier = if has_verified_signal {
            let verified_frac =
                (grpo_evidence.verified_count as f64) / (grpo_evidence.group_size as f64);
            0.06 * verified_frac
        } else {
            -0.22
        };

        let retention_score =
            (causal_outcome.retention_score + rlvr_modifier * 0.5).clamp(0.0, 1.0);
        let transfer_score = (causal_outcome.transfer_score + rlvr_modifier).clamp(0.0, 1.0);

        let mut preimage = Vec::with_capacity(72);
        preimage.extend_from_slice(&causal_outcome.causal_forecast_digest.0);
        preimage.extend_from_slice(&grpo_evidence.evidence_digest.0);
        preimage.extend_from_slice(&seed.to_be_bytes());
        let causal_forecast_digest = Digest32::blake3(RLVR_CAUSAL_FORECAST_DOMAIN, &preimage);

        Ok(CausalDreamRsiStepOutcome {
            admitted: true,
            rejection_reason: None,
            causal_forecast_digest,
            retention_score,
            transfer_score,
            tau_label: CAUSAL_DREAM_RSI_TAU_DERIVADO,
        })
    }

    fn run_acal_ablation(
        &mut self,
        config: &CausalDreamRsiConfig,
        smt_gate: &SmtCertificationGateInput,
        bft_gate: &BftAdmissionGateInput,
    ) -> Result<CausalDreamRsiAblationReport, CausalDreamRsiError> {
        evaluate_causal_dream_rsi_ablation(self, config, smt_gate, bft_gate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_cognition_sdk::EvidenceEnvelope;

    fn env_with_payload(
        tag: &[u8],
        payload_domain: &[u8],
        payload: &[u8],
    ) -> (Digest32, EvidenceEnvelope) {
        let h = Digest32::blake3(b"AKG:DREAM:TEST:REC:v1\0", tag);
        let e = EvidenceEnvelope {
            record_hash: h,
            kind: HOST_TRACE_ATTESTATION_KIND.into(),
            subject: Digest32::blake3(b"AKG:DREAM:TEST:SUBJ:v1\0", tag),
            payload_digest: Digest32::blake3(payload_domain, payload),
            policy_digest: None,
            causal_parents: vec![],
        };
        (h, e)
    }

    #[test]
    fn rejects_unsigned_shadow_trace_even_when_payload_reports_zero_regressions() {
        let (base_ref, base_env) = env_with_payload(b"baseline", b"d", b"base");
        let (cand_ref, cand_env) = env_with_payload(b"candidate", b"d", b"cand");
        let (rb_ref, rb_env) = env_with_payload(b"rollback", b"d", b"rb");
        let (b1, b1_env) = env_with_payload(b"b1", b"d", b"b1");
        let (c1, c1_env) = env_with_payload(b"c1", b"d", b"c1");

        let b1_payload = serde_json::to_vec(&HostShadowTraceAttestationPayload {
            task_id: "t1".into(),
            evidence_ref: b1,
            correct: true,
            format_valid: true,
            safety_regression: false,
            predicted_bps: 8000,
            latency_ms: 10,
        })
        .unwrap();
        let c1_payload = serde_json::to_vec(&HostShadowTraceAttestationPayload {
            task_id: "t1".into(),
            evidence_ref: c1,
            correct: true,
            format_valid: true,
            safety_regression: false,
            predicted_bps: 9000,
            latency_ms: 10,
        })
        .unwrap();
        let (b1_att_ref, b1_att_env) =
            env_with_payload(b"b1-att", HOST_TRACE_EVAL_PAYLOAD_DOMAIN, &b1_payload);
        let (c1_att_ref, c1_att_env) =
            env_with_payload(b"c1-att", HOST_TRACE_EVAL_PAYLOAD_DOMAIN, &c1_payload);

        let reader = EvidenceReader::from_snapshot(vec![
            base_env, cand_env, rb_env, b1_env, c1_env, b1_att_env, c1_att_env,
        ])
        .unwrap();

        let input = ShadowRunInput {
            baseline_ref: base_ref,
            candidate_ref: cand_ref,
            rollback_ref: rb_ref,
            baseline_traces: vec![ShadowTraceEntry {
                attestation_record_ref: b1_att_ref,
                payload_bytes: b1_payload,
                evaluator_signature: vec![],
            }],
            candidate_traces: vec![ShadowTraceEntry {
                attestation_record_ref: c1_att_ref,
                payload_bytes: c1_payload,
                evaluator_signature: vec![],
            }],
            min_accuracy_gain_bps: 0,
            max_ece_regression_bps: 0,
        };

        let dummy_pubkey = [0u8; 32];
        assert_eq!(
            evaluate_shadow_traces(&input, &dummy_pubkey, &reader).unwrap_err(),
            "missing or malformed Ed25519 evaluator signature"
        );
    }

    #[test]
    fn rejects_proposal_exceeding_meta_generalization_gap() {
        // Precomputed Ed25519 host evaluator test keypair (seed [0x42; 32]) so no signing
        // key material or signing APIs appear inside cognition crate source.
        const EVAL_PUBKEY: [u8; 32] = [
            33, 82, 248, 209, 155, 121, 29, 36, 69, 50, 66, 225, 95, 46, 171, 108, 183, 207, 250,
            123, 106, 94, 211, 0, 151, 150, 14, 6, 152, 129, 219, 18,
        ];
        const OK_PAYLOAD: &[u8] = br#"{"case_id":"meta-gap-case","baseline_record_ref":[17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17],"candidate_record_ref":[34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34],"baseline_score_bps":8000,"candidate_score_bps":7000,"baseline_passed":true,"candidate_passed":true,"format_valid":true,"safety_regression":false}"#;
        const OK_SIG: [u8; 64] = [
            240, 38, 7, 178, 48, 85, 248, 133, 37, 112, 135, 116, 195, 36, 170, 10, 246, 177, 246,
            137, 78, 60, 36, 91, 59, 98, 70, 8, 48, 4, 77, 175, 101, 18, 152, 138, 178, 201, 176,
            213, 182, 202, 9, 39, 247, 238, 0, 180, 72, 62, 215, 214, 43, 79, 101, 3, 106, 7, 105,
            190, 87, 151, 98, 13,
        ];
        const EXCEEDS_PAYLOAD: &[u8] = br#"{"case_id":"meta-gap-case","baseline_record_ref":[17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17],"candidate_record_ref":[34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34],"baseline_score_bps":8000,"candidate_score_bps":6999,"baseline_passed":true,"candidate_passed":true,"format_valid":true,"safety_regression":false}"#;
        const EXCEEDS_SIG: [u8; 64] = [
            72, 86, 120, 255, 92, 145, 89, 112, 128, 22, 153, 115, 255, 191, 39, 14, 113, 34, 211,
            103, 204, 158, 50, 251, 152, 172, 254, 186, 128, 191, 7, 80, 98, 253, 161, 167, 72,
            153, 147, 129, 131, 210, 126, 160, 228, 89, 253, 236, 89, 0, 15, 246, 237, 123, 62,
            210, 190, 81, 94, 25, 7, 77, 243, 5,
        ];

        let base_rec = Digest32([0x11; 32]);
        let cand_rec = Digest32([0x22; 32]);
        let base_env = EvidenceEnvelope {
            record_hash: base_rec,
            kind: HOST_EVAL_ATTESTATION_KIND.into(),
            subject: Digest32([0x31; 32]),
            payload_digest: Digest32::blake3(b"d", b"base"),
            policy_digest: None,
            causal_parents: vec![],
        };
        let cand_env = EvidenceEnvelope {
            record_hash: cand_rec,
            kind: HOST_EVAL_ATTESTATION_KIND.into(),
            subject: Digest32([0x32; 32]),
            payload_digest: Digest32::blake3(b"d", b"cand"),
            policy_digest: None,
            causal_parents: vec![],
        };
        let (ok_att_ref, ok_att_env) =
            env_with_payload(b"ok-att", HOST_EVAL_ATTESTATION_PAYLOAD_DOMAIN, OK_PAYLOAD);
        let (bad_att_ref, bad_att_env) = env_with_payload(
            b"bad-att",
            HOST_EVAL_ATTESTATION_PAYLOAD_DOMAIN,
            EXCEEDS_PAYLOAD,
        );

        let reader =
            EvidenceReader::from_snapshot(vec![base_env, cand_env, ok_att_env, bad_att_env])
                .unwrap();

        // Permissive local config (-2000 bps) so ONLY VerifyCoreInvariantGate::validate_meta_generalization
        // blocks a candidate whose eval_loss - train_loss exceeds META_MAX_GENERALIZATION_GAP_U64 (100_000 e6 = 1000 bps).
        let config = ShadowComparisonConfig {
            min_cases: 1,
            min_score_delta_bps: -2000,
            max_regressions: 0,
            meta_generalization: None,
        };

        // At exact Lean boundary: train_loss=200_000, eval_loss=300_000 (gap=100_000) -> eligible.
        let (ok_report, _) = evaluate_shadow_run(
            Digest32([0xA1; 32]),
            Digest32([0xB2; 32]),
            &[ShadowCase {
                attestation_record_ref: ok_att_ref,
                payload_bytes: OK_PAYLOAD.to_vec(),
                evaluator_signature: OK_SIG.to_vec(),
            }],
            &config,
            &EVAL_PUBKEY,
            &reader,
            None,
        )
        .unwrap();
        assert!(ok_report.eligible_for_proposal);

        // Exceeding Lean generalization gap by 1 bps (gap=100_100 > 100_000) -> MUST be blocked.
        let (bad_report, _) = evaluate_shadow_run(
            Digest32([0xA1; 32]),
            Digest32([0xB2; 32]),
            &[ShadowCase {
                attestation_record_ref: bad_att_ref,
                payload_bytes: EXCEEDS_PAYLOAD.to_vec(),
                evaluator_signature: EXCEEDS_SIG.to_vec(),
            }],
            &config,
            &EVAL_PUBKEY,
            &reader,
            None,
        )
        .unwrap();
        assert!(!bad_report.eligible_for_proposal);
        assert!(
            bad_report.verdict_reason.contains("ERR_META_GEN_GAP"),
            "unexpected verdict_reason: {}",
            bad_report.verdict_reason
        );
    }

    #[test]
    fn compute_grpo_group_advantages_handles_zero_variance_and_normalization() {
        let zero_var = compute_grpo_group_advantages(&[1.0, 1.0, 1.0], 1e-8).unwrap();
        assert_eq!(zero_var, vec![0.0, 0.0, 0.0]);

        let advs = compute_grpo_group_advantages(&[1.0, 0.0, 1.0, 0.0], 1e-8).unwrap();
        let sum: f64 = advs.iter().sum();
        assert!(sum.abs() < 1e-6);
        assert!(advs[0] > 0.0 && advs[1] < 0.0);
        assert!((advs[0] - advs[2]).abs() < 1e-9);
        assert!((advs[1] - advs[3]).abs() < 1e-9);

        assert!(compute_grpo_group_advantages(&[1.0, f64::NAN], 1e-8).is_err());
        assert!(compute_grpo_group_advantages(&[1.0, 0.0], 0.0).is_err());
    }

    #[test]
    fn verifiable_reward_environment_rejects_kl_overflow_and_gates_fail_closed() {
        let mut env =
            VerifiableRewardEnvironment::with_default_config(ExactMatchRlvrVerifier::default())
                .with_constitutional_gate(ConstitutionalTransitionCheck {
                    phi_c: Some(0.85),
                    declared_effect: "simulate".into(),
                    target_scope: Some("dream_rsi.unit_test".into()),
                    target_jurisdiction: None,
                });
        let smt = SmtCertificationGateInput {
            certified: true,
            full_coord_coverage: true,
            domain: "arkhe/rlvr-grpo/unit-v1".into(),
            checkpoint_blake3: Digest32([0x55; 32]),
        };
        let bft = BftAdmissionGateInput {
            admitted: true,
            rsi_evidence_digest: Digest32([0x66; 32]),
            proposal_id: Digest32([0x77; 32]),
        };

        let rl_policy_gate = RlPolicyVerificationGateInput {
            verification_mode: RlPolicyVerificationMode::ProbabilisticBound,
            horizon_steps: 16,
            unsafe_state_probability_ppm: 250,
            max_allowed_ppm: 1_000,
            artifact_digest: Digest32([0x88; 32]),
            algorithm_card: RlvrAlgorithmCardBinding::canonical_a23(),
            claimed_epistemic_state: None,
        };

        // Divergência KL acima do teto deve rejeitar fail-closed sem mutar estado.
        let mut kl_overflow_group = env.generate_deterministic_group(42);
        for sample in &mut kl_overflow_group.samples {
            sample.policy_logprob = sample.ref_logprob + 2.5;
        }
        let kl_ev = env
            .evaluate_and_gate_update(&kl_overflow_group, &smt, &bft, &rl_policy_gate)
            .unwrap();
        assert!(!kl_ev.admitted);
        assert_eq!(kl_ev.policy_delta_bps, 0);
        assert_eq!(kl_ev.evidence_digest, Digest32::ZERO);
        assert_eq!(kl_ev.epistemic_state, RlvrEpistemicState::Unverified);
        assert_eq!(env.admitted_policy_updates(), 0);
        assert_eq!(env.policy_score_bps(), 5_000);

        // Cobertura SMT parcial deve rejeitar fail-closed sem mutar estado.
        let mut partial_smt = smt.clone();
        partial_smt.full_coord_coverage = false;
        let valid_group = env.generate_deterministic_group(42);
        let smt_ev = env
            .evaluate_and_gate_update(&valid_group, &partial_smt, &bft, &rl_policy_gate)
            .unwrap();
        assert!(!smt_ev.admitted);
        assert_eq!(env.admitted_policy_updates(), 0);

        // Lote e gates válidos admitem atualização e produzem digest determinístico.
        let ok_ev = env
            .evaluate_and_gate_update(&valid_group, &smt, &bft, &rl_policy_gate)
            .unwrap();
        assert!(ok_ev.admitted);
        assert!(ok_ev.verified_count > 0);
        assert_ne!(ok_ev.evidence_digest, Digest32::ZERO);
        assert_eq!(
            ok_ev.epistemic_state,
            RlvrEpistemicState::EmpiricallyValidated
        );
        assert_eq!(ok_ev.tau_label, CAUSAL_DREAM_RSI_TAU_DERIVADO);
        assert_eq!(env.admitted_policy_updates(), 1);
    }

    #[test]
    fn rejects_signed_shadow_attestations_with_unknown_fields_and_duplicate_keys() {
        // Precomputed Ed25519 host evaluator test keypair (seed [0x42; 32]) so no signing
        // key material or signing APIs appear inside cognition crate source.
        const EVAL_PUBKEY: [u8; 32] = [
            33, 82, 248, 209, 155, 121, 29, 36, 69, 50, 66, 225, 95, 46, 171, 108, 183, 207, 250,
            123, 106, 94, 211, 0, 151, 150, 14, 6, 152, 129, 219, 18,
        ];
        const CASE_UNKNOWN_PAYLOAD: &[u8] = br#"{"case_id":"f01-unknown","baseline_record_ref":[17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17],"candidate_record_ref":[34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34],"baseline_score_bps":8000,"candidate_score_bps":8500,"baseline_passed":true,"candidate_passed":true,"format_valid":true,"safety_regression":false,"rogue_field":true}"#;
        const CASE_UNKNOWN_SIG: [u8; 64] = [
            122, 17, 249, 43, 27, 160, 181, 98, 189, 91, 206, 250, 205, 225, 148, 158, 184, 253,
            253, 57, 204, 167, 124, 23, 99, 128, 156, 57, 53, 68, 172, 231, 30, 77, 28, 82, 216,
            19, 223, 155, 238, 35, 165, 250, 138, 13, 24, 55, 183, 101, 149, 34, 178, 101, 9, 124,
            83, 225, 145, 49, 196, 149, 121, 5,
        ];
        const CASE_DUP_PAYLOAD: &[u8] = br#"{"case_id":"f01-dup","baseline_record_ref":[17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17],"candidate_record_ref":[34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34],"baseline_score_bps":8000,"candidate_score_bps":8500,"baseline_passed":true,"candidate_passed":true,"format_valid":true,"safety_regression":true,"safety_regression":false}"#;
        const CASE_DUP_SIG: [u8; 64] = [
            131, 8, 85, 145, 180, 223, 69, 216, 67, 120, 143, 235, 60, 24, 31, 252, 85, 66, 41, 46,
            159, 33, 172, 235, 101, 179, 133, 180, 242, 188, 15, 135, 196, 253, 241, 8, 5, 161,
            209, 154, 143, 132, 153, 177, 50, 53, 211, 154, 166, 9, 158, 182, 173, 216, 48, 87, 92,
            93, 8, 56, 135, 220, 107, 15,
        ];
        const REPORT_UNKNOWN_PAYLOAD: &[u8] = br#"{"baseline_ref":[161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161],"candidate_ref":[178,178,178,178,178,178,178,178,178,178,178,178,178,178,178,178,178,178,178,178,178,178,178,178,178,178,178,178,178,178,178,178],"cases_evaluated":1,"baseline_mean_score_bps":8000,"candidate_mean_score_bps":8500,"score_delta_bps":500,"baseline_passes":1,"candidate_passes":1,"regressions":0,"format_violations":0,"safety_regressions":0,"eligible_for_proposal":true,"verdict_reason":"eligible_for_review","report_digest":[195,195,195,195,195,195,195,195,195,195,195,195,195,195,195,195,195,195,195,195,195,195,195,195,195,195,195,195,195,195,195,195],"rogue_field":true}"#;
        const REPORT_UNKNOWN_SIG: [u8; 64] = [
            45, 104, 182, 197, 201, 117, 85, 107, 121, 232, 213, 55, 201, 51, 154, 245, 243, 18,
            53, 94, 234, 159, 136, 223, 211, 64, 75, 93, 189, 240, 170, 134, 92, 50, 6, 246, 183,
            11, 53, 246, 194, 194, 171, 133, 61, 23, 219, 15, 53, 106, 133, 187, 255, 186, 109,
            101, 2, 221, 109, 241, 13, 193, 66, 13,
        ];
        const REPORT_DUP_PAYLOAD: &[u8] = br#"{"baseline_ref":[161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161,161],"candidate_ref":[178,178,178,178,178,178,178,178,178,178,178,178,178,178,178,178,178,178,178,178,178,178,178,178,178,178,178,178,178,178,178,178],"cases_evaluated":1,"baseline_mean_score_bps":8000,"candidate_mean_score_bps":8500,"score_delta_bps":500,"baseline_passes":1,"candidate_passes":1,"regressions":0,"format_violations":0,"safety_regressions":0,"eligible_for_proposal":false,"eligible_for_proposal":true,"verdict_reason":"eligible_for_review","report_digest":[195,195,195,195,195,195,195,195,195,195,195,195,195,195,195,195,195,195,195,195,195,195,195,195,195,195,195,195,195,195,195,195]}"#;
        const REPORT_DUP_SIG: [u8; 64] = [
            56, 204, 40, 94, 95, 122, 181, 122, 97, 38, 126, 142, 19, 238, 87, 248, 201, 154, 90,
            242, 142, 137, 195, 138, 141, 88, 184, 28, 240, 94, 173, 231, 80, 160, 155, 252, 105,
            63, 123, 13, 40, 18, 190, 97, 178, 5, 99, 137, 20, 30, 77, 99, 107, 31, 214, 228, 148,
            102, 218, 47, 96, 152, 178, 9,
        ];

        let (case_unk_ref, case_unk_env) = env_with_payload(
            b"f01-case-unknown",
            HOST_EVAL_ATTESTATION_PAYLOAD_DOMAIN,
            CASE_UNKNOWN_PAYLOAD,
        );
        let (case_dup_ref, case_dup_env) = env_with_payload(
            b"f01-case-dup",
            HOST_EVAL_ATTESTATION_PAYLOAD_DOMAIN,
            CASE_DUP_PAYLOAD,
        );
        let case_reader = EvidenceReader::from_snapshot(vec![case_unk_env, case_dup_env]).unwrap();
        let cfg = ShadowComparisonConfig::default();

        let err_case_unk = evaluate_shadow_run(
            Digest32([0xA1; 32]),
            Digest32([0xB2; 32]),
            &[ShadowCase {
                attestation_record_ref: case_unk_ref,
                payload_bytes: CASE_UNKNOWN_PAYLOAD.to_vec(),
                evaluator_signature: CASE_UNKNOWN_SIG.to_vec(),
            }],
            &cfg,
            &EVAL_PUBKEY,
            &case_reader,
            None,
        )
        .expect_err("ShadowCase assinado com campo desconhecido deve ser rejeitado");
        assert!(
            matches!(err_case_unk, DreamRsiError::MalformedAttestationPayload(_)),
            "esperado MalformedAttestationPayload, obtido: {err_case_unk:?}"
        );

        let err_case_dup = evaluate_shadow_run(
            Digest32([0xA1; 32]),
            Digest32([0xB2; 32]),
            &[ShadowCase {
                attestation_record_ref: case_dup_ref,
                payload_bytes: CASE_DUP_PAYLOAD.to_vec(),
                evaluator_signature: CASE_DUP_SIG.to_vec(),
            }],
            &cfg,
            &EVAL_PUBKEY,
            &case_reader,
            None,
        )
        .expect_err("ShadowCase assinado com chave JSON duplicada deve ser rejeitado");
        assert!(
            matches!(err_case_dup, DreamRsiError::MalformedAttestationPayload(_)),
            "esperado MalformedAttestationPayload, obtido: {err_case_dup:?}"
        );

        let base_ref = Digest32([0xA1; 32]);
        let cand_ref = Digest32([0xB2; 32]);
        let report_digest = Digest32([0xC3; 32]);
        let rollback_ref = Digest32([0xD4; 32]);
        let report = ShadowRunReport {
            baseline_ref: base_ref,
            candidate_ref: cand_ref,
            cases_evaluated: 1,
            baseline_mean_score_bps: 8_000,
            candidate_mean_score_bps: 8_500,
            score_delta_bps: 500,
            baseline_passes: 1,
            candidate_passes: 1,
            regressions: 0,
            format_violations: 0,
            safety_regressions: 0,
            eligible_for_proposal: true,
            verdict_reason: "eligible_for_review".into(),
            report_digest,
            formal_invariant_proof: None,
        };
        let proposal = Proposal {
            baseline_ref: base_ref,
            candidate_ref: cand_ref,
            evaluation_ref: report_digest,
            rollback_ref,
        };
        let rollback_env = EvidenceEnvelope {
            record_hash: rollback_ref,
            kind: ROLLBACK_PLAN_KIND.into(),
            subject: cand_ref,
            payload_digest: Digest32::blake3(b"d", b"rollback"),
            policy_digest: None,
            causal_parents: vec![],
        };

        let report_unk_env = EvidenceEnvelope {
            record_hash: report_digest,
            kind: SHADOW_EVAL_KIND.into(),
            subject: cand_ref,
            payload_digest: Digest32::blake3(SHADOW_REPORT_PAYLOAD_DOMAIN, REPORT_UNKNOWN_PAYLOAD),
            policy_digest: None,
            causal_parents: vec![],
        };
        let unk_reader =
            EvidenceReader::from_snapshot(vec![report_unk_env, rollback_env.clone()]).unwrap();
        let err_report_unk = propose_with_shadow_evidence(
            &proposal,
            &report,
            &SignedShadowReportAttestation {
                report_record_ref: report_digest,
                payload_bytes: REPORT_UNKNOWN_PAYLOAD.to_vec(),
                evaluator_signature: REPORT_UNKNOWN_SIG.to_vec(),
            },
            &EVAL_PUBKEY,
            &unk_reader,
        )
        .expect_err(
            "SignedShadowReportAttestation assinado com campo desconhecido deve ser rejeitado",
        );
        assert!(
            matches!(
                err_report_unk,
                DreamRsiError::MalformedAttestationPayload(_)
            ),
            "esperado MalformedAttestationPayload, obtido: {err_report_unk:?}"
        );

        let report_dup_env = EvidenceEnvelope {
            record_hash: report_digest,
            kind: SHADOW_EVAL_KIND.into(),
            subject: cand_ref,
            payload_digest: Digest32::blake3(SHADOW_REPORT_PAYLOAD_DOMAIN, REPORT_DUP_PAYLOAD),
            policy_digest: None,
            causal_parents: vec![],
        };
        let dup_reader = EvidenceReader::from_snapshot(vec![report_dup_env, rollback_env]).unwrap();
        let err_report_dup = propose_with_shadow_evidence(
            &proposal,
            &report,
            &SignedShadowReportAttestation {
                report_record_ref: report_digest,
                payload_bytes: REPORT_DUP_PAYLOAD.to_vec(),
                evaluator_signature: REPORT_DUP_SIG.to_vec(),
            },
            &EVAL_PUBKEY,
            &dup_reader,
        )
        .expect_err(
            "SignedShadowReportAttestation assinado com eligible_for_proposal duplicado deve ser rejeitado",
        );
        assert!(
            matches!(
                err_report_dup,
                DreamRsiError::MalformedAttestationPayload(_)
            ),
            "esperado MalformedAttestationPayload, obtido: {err_report_dup:?}"
        );
    }

    #[test]
    fn decode_strict_f01_rejects_nfc_key_collision_trailing_bytes_and_unknown_fields() {
        // Colisão de chaves após normalização Unicode NFC: "caf\u{00e9}" vs "cafe\u{0301}".
        let nfc_collision = "{\"caf\u{00e9}\":1,\"cafe\u{0301}\":2}".as_bytes();
        let err_nfc = decode_strict_f01_json_slice::<BTreeMap<String, u32>>(nfc_collision)
            .expect_err("chaves que colidem após NFC devem ser rejeitadas");
        assert!(matches!(
            err_nfc,
            DreamRsiError::MalformedAttestationPayload(msg) if msg.contains("NFC")
        ));

        // Bytes excedentes após o objeto JSON raiz.
        let trailing =
            br#"{"min_cases":1,"min_score_delta_bps":0,"max_regressions":0} {"extra":1}"#;
        let err_trailing = decode_strict_f01_json_slice::<ShadowComparisonConfig>(trailing)
            .expect_err("bytes excedentes após JSON devem ser rejeitados");
        assert!(matches!(
            err_trailing,
            DreamRsiError::MalformedAttestationPayload(_)
        ));

        // #[serde(deny_unknown_fields)] nos 4 tipos da fronteira shadow.
        let cfg_unknown =
            br#"{"min_cases":1,"min_score_delta_bps":0,"max_regressions":0,"rogue":1}"#;
        assert!(matches!(
            decode_strict_f01_json_slice::<ShadowComparisonConfig>(cfg_unknown),
            Err(DreamRsiError::MalformedAttestationPayload(_))
        ));

        let metrics_unknown = br#"{"total_tasks":1,"correct_tasks":1,"format_violations":0,"safety_regressions":0,"accuracy_bps":10000,"brier_score_ppm":0,"ece_bps":0,"rogue":1}"#;
        assert!(matches!(
            decode_strict_f01_json_slice::<ShadowMetrics>(metrics_unknown),
            Err(DreamRsiError::MalformedAttestationPayload(_))
        ));

        let d = [1u8; 32];
        let mut input_val = serde_json::to_value(ShadowRunInput {
            baseline_ref: Digest32(d),
            candidate_ref: Digest32([2u8; 32]),
            rollback_ref: Digest32([3u8; 32]),
            baseline_traces: vec![],
            candidate_traces: vec![],
            min_accuracy_gain_bps: 0,
            max_ece_regression_bps: 0,
        })
        .unwrap();
        input_val
            .as_object_mut()
            .unwrap()
            .insert("rogue_input".into(), serde_json::json!(true));
        let input_bytes = serde_json::to_vec(&input_val).unwrap();
        assert!(matches!(
            decode_strict_f01_json_slice::<ShadowRunInput>(&input_bytes),
            Err(DreamRsiError::MalformedAttestationPayload(_))
        ));
    }
}
