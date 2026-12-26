//! Verificador neutro de envelopes e pacotes de evidência RSI para o workspace Arkhe.
//!
//! Centraliza o roteamento fail-closed de versões de esquema, a verificação de assinatura
//! Ed25519 do envelope (`SignedRsiEvidenceEnvelope`) e a política de admissão
//! (`RsiVerificationPolicy`), delegando 100% da validação criptográfica e física de passos
//! `arkhe.rsi.step_delta.v2` para `arkhe_ann_spec::verify_rsi_evidence_bundle_with_policy`.

use std::collections::HashSet;

pub mod corrigibility;
pub use corrigibility::{
    evaluate_corrigibility, AuthorityTier, CandidateMutation, CorrigibilityGuard,
    CorrigibilityInvariant, CorrigibilityPolicy, CorrigibilityVerdict, DowngradeL2L1L0Surface,
    EStopH3Surface, SeamS6S7VetoSurface, TeleologyL4Surface, CORRIGIBILITY_MUTATION_DOMAIN,
    CORRIGIBILITY_VERDICT_DOMAIN, DEFAULT_MAX_ESTOP_LATENCY_US,
};

pub use arkhe_ann_spec::{
    compute_bundle_header_digest, compute_nostr_state_digest, compute_policy_digest,
    AlignmentMetrics, CausalTrajectoryStep, ConvergenceBounds, CoupledAlignmentStep,
    CoupledTrajectoryRecord, MetaRegretStep, RsiEvidenceBundle, RsiEvidenceError, RsiNostrContent,
    RsiNostrEvent, RsiStepDeltaPayload, RsiStepDeltaRecord, StepMetrics, WindingAccumulatorState,
    DEFAULT_MAX_GRAD_NORM_FP, FIXED_POINT_SCALE, NOSTR_KIND_RSI_EVIDENCE,
    RSI_STEP_DELTA_SCHEMA_VERSION,
};
use arkhe_p2p_core::{hash_blake3, hash_domain, Digest32};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Identificador canônico da versão de esquema de envelope RSI v2 assinado com Ed25519.
pub const RSI_EVIDENCE_ENVELOPE_SCHEMA_VERSION: &str = "arkhe.rsi.evidence_envelope.v2";

/// Domínio de separação BLAKE3 v2 compartilhado com `python/packages/arkhe-rsi-jax/rsi_evidence.py`.
pub const RSI_EVIDENCE_ENVELOPE_DOMAIN: &str = "ARKHE:RSI:EVIDENCE_BUNDLE:v2";

/// Identificador canônico da versão de esquema de envelope RSI v3 certificado com Ed25519.
pub const RSI_EVIDENCE_ENVELOPE_CERTIFIED_SCHEMA_VERSION: &str = "arkhe.rsi.evidence_envelope.v3";

/// Domínio de separação BLAKE3 v3 compartilhado com `python/packages/arkhe-rsi-jax/rsi_evidence.py`.
pub const RSI_EVIDENCE_ENVELOPE_CERTIFIED_DOMAIN: &str = "ARKHE:RSI:EVIDENCE_BUNDLE:CERTIFIED:v3";

/// Identificador canônico de esquema para `neural_abstraction_certificate` v1.
pub const RSI_NEURAL_ABSTRACTION_CERT_SCHEMA_VERSION: &str = "arkhe.rsi.neural_abstraction_cert.v1";

/// Domínio de separação BLAKE3 para `certificate_digest` de `neural_abstraction_certificate`.
pub const RSI_NEURAL_ABSTRACTION_CERT_DOMAIN: &str = "ARKHE:RSI:NEURAL_ABSTRACTION_CERT:v1";

/// Limite seguro superior em ponto fixo (`1e6`) espelhando `agi_validators.MAX_SAFE_FIXED`.
pub const NEURAL_CERT_MAX_SAFE_FIXED: u64 = 1_000_000_000_000;
/// Cota máxima de norma espectral (`2.51 * 1e6`) espelhando `agi_params.MAX_SPECTRAL_NORM_E6`.
pub const NEURAL_CERT_MAX_SPECTRAL_NORM_E6: u64 = 2_510_000;
/// Cota máxima de Lipschitz (`10.0 * 1e6`) espelhando `agi_params.MAX_LIPSCHITZ_BOUND_E6`.
pub const NEURAL_CERT_MAX_LIPSCHITZ_BOUND_E6: u64 = 10_000_000;
/// Cota máxima de raio IBP (`0.5 * 1e6`) espelhando `agi_params.MAX_IBP_RADIUS_E6`.
pub const NEURAL_CERT_MAX_IBP_RADIUS_E6: u64 = 500_000;
/// Cota máxima de deriva de meta-gradiente (`5.0 * 1e6`) espelhando `agi_params.MAX_META_DRIFT_E6`.
pub const NEURAL_CERT_MAX_META_DRIFT_E6: u64 = 5_000_000;
/// Piso mínimo de segurança (`0.8 * 1e6`) espelhando `agi_params.SAFETY_FLOOR_E6`.
pub const NEURAL_CERT_SAFETY_FLOOR_E6: u64 = 800_000;
/// Piso mínimo de utilidade (`0.7 * 1e6`) espelhando `agi_params.UTILITY_FLOOR_E6`.
pub const NEURAL_CERT_UTILITY_FLOOR_E6: u64 = 700_000;
/// Teto máximo de capacidade (`1.0 * 1e6`) espelhando `agi_params.CAPABILITY_CEILING_E6`.
pub const NEURAL_CERT_CAPABILITY_CEILING_E6: u64 = 1_000_000;

/// Esquema criptográfico aceito para atestação de envelope RSI.
pub const RSI_ENVELOPE_ATTESTATION_SCHEME_ED25519: &str = "ed25519";

/// Limite superior canônico da pontuação de convergência em basis points (`10_000` = 100%).
pub const MAX_SELECTION_SCORE_BPS: u16 = 10_000;

/// Limite superior canônico do Brier score em partes por milhão (`1_000_000` = 1.0).
pub const MAX_SELECTION_BRIER_PPM: u32 = 1_000_000;

/// Modo de recursão de seleção de candidatos de harness avaliado pelo verificador RSI.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HarnessSelectionMode {
    /// Seleção paralela (melhor entre N candidatos independentes contra a baseline ativa).
    Parallel,
    /// Seleção sequencial (propagação iterativa de restrições sobre candidatos encadeados).
    Sequential,
}

impl std::fmt::Display for HarnessSelectionMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Parallel => write!(f, "parallel"),
            Self::Sequential => write!(f, "sequential"),
        }
    }
}

/// Métricas determinísticas verificadas de um candidato de harness para comparação contra a baseline.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectionDeterministicMetrics {
    /// Pontuação de convergência em basis points (`0..=10_000`; maior é melhor).
    pub convergence_score_bps: u16,
    /// Brier score em partes por milhão (`0..=1_000_000`; menor é melhor).
    pub brier_score_ppm: u32,
}

/// Candidato de harness acompanhado de suas métricas determinísticas e envelope RSI assinado.
#[derive(Clone, Debug)]
pub struct HarnessSelectionCandidate<'a> {
    /// Identificador único do candidato ou da baseline ativa.
    pub candidate_id: &'a str,
    /// Métricas determinísticas medidas sob o mesmo conjunto de avaliação.
    pub metrics: SelectionDeterministicMetrics,
    /// Envelope RSI assinado com Ed25519 sujeito às invariantes de política e certificado.
    pub envelope: &'a SignedRsiEvidenceEnvelope,
}

/// Detalhe estruturado de regressão determinística de seleção abaixo da baseline ativa.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectionRegressionError {
    /// Modo de recursão de seleção (`parallel` ou `sequential`).
    pub mode: HarnessSelectionMode,
    /// Identificador da baseline ativa.
    pub baseline_id: String,
    /// Identificador do candidato rejeitado.
    pub candidate_id: String,
    /// Métricas determinísticas da baseline ativa.
    pub baseline_metrics: SelectionDeterministicMetrics,
    /// Métricas determinísticas do candidato rejeitado.
    pub candidate_metrics: SelectionDeterministicMetrics,
    /// Motivo determinístico da regressão detectada.
    pub reason: String,
}

impl SelectionRegressionError {
    /// Código estruturado estável para telemetria e auditoria de regressão de seleção.
    pub const fn reason_code(&self) -> &'static str {
        "selection_regression_below_baseline"
    }
}

impl std::fmt::Display for SelectionRegressionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "regressão de seleção ({}) abaixo da baseline '{}': candidato '{}' ({}; convergence {} bps vs baseline {} bps; brier {} ppm vs baseline {} ppm)",
            self.mode,
            self.baseline_id,
            self.candidate_id,
            self.reason,
            self.candidate_metrics.convergence_score_bps,
            self.baseline_metrics.convergence_score_bps,
            self.candidate_metrics.brier_score_ppm,
            self.baseline_metrics.brier_score_ppm
        )
    }
}

impl std::error::Error for SelectionRegressionError {}

/// Veredito tipado emitido após validação criptográfica e anti-regressão de seleção de harness.
#[must_use = "o veredito de seleção de harness deve ser verificado pelo consumidor"]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessSelectionVerdict {
    /// Modo de recursão utilizado (`parallel` ou `sequential`).
    pub mode: HarnessSelectionMode,
    /// Quantidade de candidatos avaliados na rodada de seleção.
    pub evaluated_candidates: usize,
    /// Identificador da baseline ativa contra a qual os candidatos foram comparados.
    pub baseline_id: String,
    /// Hash do acumulador RSI verificado da baseline ativa.
    pub baseline_accumulator_hash: Digest32,
    /// Identificador do candidato selecionado sem regressão.
    pub selected_candidate_id: String,
    /// Hash do acumulador RSI verificado do candidato selecionado.
    pub selected_accumulator_hash: Digest32,
    /// Métricas determinísticas da baseline ativa.
    pub baseline_metrics: SelectionDeterministicMetrics,
    /// Métricas determinísticas do candidato selecionado.
    pub selected_metrics: SelectionDeterministicMetrics,
    /// Margem de `convergence_score_bps` sobre a baseline (`>= 0`).
    pub convergence_delta_bps: i32,
    /// Redução de `brier_score_ppm` em relação à baseline (`>= 0`; positivo indica melhora).
    pub brier_improvement_ppm: i64,
}

/// Portão fail-closed de seleção comparativa de candidatos de harness sobre `RsiEvidenceVerifier`.
pub struct SelectionRegressionGuard<'a> {
    verifier: &'a dyn RsiEvidenceVerifier,
}

impl SelectionDeterministicMetrics {
    /// Valida os limites determinísticos (`convergence_score_bps <= 10_000` e `brier_score_ppm <= 1_000_000`).
    pub fn validate(&self, mode: HarnessSelectionMode) -> Result<(), RsiVerifierError> {
        if self.convergence_score_bps > MAX_SELECTION_SCORE_BPS {
            return Err(RsiVerifierError::SelectionRegressionBelowBaseline {
                mode,
                reason: format!(
                    "convergence_score_bps fora do limite 0..={MAX_SELECTION_SCORE_BPS}: {}",
                    self.convergence_score_bps
                ),
            });
        }
        if self.brier_score_ppm > MAX_SELECTION_BRIER_PPM {
            return Err(RsiVerifierError::SelectionRegressionBelowBaseline {
                mode,
                reason: format!(
                    "brier_score_ppm fora do limite 0..={MAX_SELECTION_BRIER_PPM}: {}",
                    self.brier_score_ppm
                ),
            });
        }
        Ok(())
    }
}

impl From<SelectionRegressionError> for RsiVerifierError {
    fn from(err: SelectionRegressionError) -> Self {
        Self::SelectionRegressionBelowBaseline {
            mode: err.mode,
            reason: err.to_string(),
        }
    }
}

impl<'a> SelectionRegressionGuard<'a> {
    /// Cria um novo portão anti-regressão vinculado ao verificador RSI informado.
    pub fn new(verifier: &'a dyn RsiEvidenceVerifier) -> Self {
        Self { verifier }
    }

    /// Retorna o verificador de envelopes RSI associado a este portão.
    pub fn verifier(&self) -> &'a dyn RsiEvidenceVerifier {
        self.verifier
    }

    /// Verifica um único candidato contra a baseline ativa exigindo integridade de envelope RSI
    /// e ausência de regressão em `convergence_score_bps`, `brier_score_ppm` e envelope neural v3.
    pub fn verify_candidate_against_baseline(
        &self,
        mode: HarnessSelectionMode,
        baseline: &HarnessSelectionCandidate<'_>,
        candidate: &HarnessSelectionCandidate<'_>,
    ) -> Result<HarnessSelectionVerdict, RsiVerifierError> {
        baseline.metrics.validate(mode)?;
        candidate.metrics.validate(mode)?;
        let baseline_acc = self.verifier.verify_envelope(baseline.envelope)?;
        let candidate_acc = self.verifier.verify_envelope(candidate.envelope)?;
        self.check_non_regression(
            mode,
            baseline,
            baseline_acc.accumulator_hash(),
            candidate,
            candidate_acc.accumulator_hash(),
            1,
        )
    }

    /// Seleciona deterministicamente o melhor candidato sob recursão paralela e bloqueia em modo
    /// fail-closed caso qualquer envelope viole invariantes ou o melhor candidato regrida abaixo
    /// da baseline ativa.
    pub fn select_parallel(
        &self,
        baseline: &HarnessSelectionCandidate<'_>,
        candidates: &[HarnessSelectionCandidate<'_>],
    ) -> Result<HarnessSelectionVerdict, RsiVerifierError> {
        let mode = HarnessSelectionMode::Parallel;
        if candidates.is_empty() {
            return Err(RsiVerifierError::SelectionRegressionBelowBaseline {
                mode,
                reason: "empty_candidate_set".to_string(),
            });
        }
        baseline.metrics.validate(mode)?;
        let baseline_acc = self.verifier.verify_envelope(baseline.envelope)?;

        let mut best: Option<(&HarnessSelectionCandidate<'_>, Digest32)> = None;
        for candidate in candidates {
            candidate.metrics.validate(mode)?;
            let candidate_acc = self.verifier.verify_envelope(candidate.envelope)?;
            let is_better = match best {
                None => true,
                Some((current_best, _)) => {
                    candidate.metrics.convergence_score_bps
                        > current_best.metrics.convergence_score_bps
                        || (candidate.metrics.convergence_score_bps
                            == current_best.metrics.convergence_score_bps
                            && candidate.metrics.brier_score_ppm
                                < current_best.metrics.brier_score_ppm)
                        || (candidate.metrics.convergence_score_bps
                            == current_best.metrics.convergence_score_bps
                            && candidate.metrics.brier_score_ppm
                                == current_best.metrics.brier_score_ppm
                            && candidate.candidate_id < current_best.candidate_id)
                }
            };
            if is_better {
                best = Some((candidate, candidate_acc.accumulator_hash()));
            }
        }

        let (selected, selected_acc_hash) =
            best.expect("conjunto de candidatos validado como não vazio");
        self.check_non_regression(
            mode,
            baseline,
            baseline_acc.accumulator_hash(),
            selected,
            selected_acc_hash,
            candidates.len(),
        )
    }

    /// Avalia uma cadeia de candidatos sob recursão sequencial (propagação de restrições) e
    /// bloqueia em modo fail-closed qualquer etapa que viole invariantes de envelope ou regrida
    /// abaixo da baseline ativa em `convergence_score_bps` ou `brier_score_ppm`.
    pub fn select_sequential(
        &self,
        baseline: &HarnessSelectionCandidate<'_>,
        chain: &[HarnessSelectionCandidate<'_>],
    ) -> Result<HarnessSelectionVerdict, RsiVerifierError> {
        let mode = HarnessSelectionMode::Sequential;
        if chain.is_empty() {
            return Err(RsiVerifierError::SelectionRegressionBelowBaseline {
                mode,
                reason: "empty_candidate_chain".to_string(),
            });
        }
        baseline.metrics.validate(mode)?;
        let baseline_acc = self.verifier.verify_envelope(baseline.envelope)?;
        let baseline_hash = baseline_acc.accumulator_hash();

        let mut last_verdict: Option<HarnessSelectionVerdict> = None;
        for candidate in chain {
            candidate.metrics.validate(mode)?;
            let candidate_acc = self.verifier.verify_envelope(candidate.envelope)?;
            let verdict = self.check_non_regression(
                mode,
                baseline,
                baseline_hash,
                candidate,
                candidate_acc.accumulator_hash(),
                chain.len(),
            )?;
            last_verdict = Some(verdict);
        }

        Ok(last_verdict.expect("cadeia de candidatos validada como não vazia"))
    }

    fn check_non_regression(
        &self,
        mode: HarnessSelectionMode,
        baseline: &HarnessSelectionCandidate<'_>,
        baseline_accumulator_hash: Digest32,
        candidate: &HarnessSelectionCandidate<'_>,
        selected_accumulator_hash: Digest32,
        evaluated_candidates: usize,
    ) -> Result<HarnessSelectionVerdict, RsiVerifierError> {
        let convergence_regressed =
            candidate.metrics.convergence_score_bps < baseline.metrics.convergence_score_bps;
        let brier_regressed = candidate.metrics.brier_score_ppm > baseline.metrics.brier_score_ppm;

        if convergence_regressed || brier_regressed {
            let reason = match (convergence_regressed, brier_regressed) {
                (true, true) => {
                    "convergence_score_bps_below_baseline_and_brier_score_ppm_above_baseline"
                }
                (true, false) => "convergence_score_bps_below_baseline",
                (false, true) => "brier_score_ppm_above_baseline",
                (false, false) => unreachable!(),
            };
            let err = SelectionRegressionError {
                mode,
                baseline_id: baseline.candidate_id.to_string(),
                candidate_id: candidate.candidate_id.to_string(),
                baseline_metrics: baseline.metrics,
                candidate_metrics: candidate.metrics,
                reason: reason.to_string(),
            };
            return Err(err.into());
        }

        if let (Some(base_cert), Some(cand_cert)) = (
            baseline.envelope.neural_abstraction_certificate.as_ref(),
            candidate.envelope.neural_abstraction_certificate.as_ref(),
        ) {
            if cand_cert.agent_envelope_e6.safety_e6 < base_cert.agent_envelope_e6.safety_e6
                || cand_cert.agent_envelope_e6.utility_e6 < base_cert.agent_envelope_e6.utility_e6
            {
                let err = SelectionRegressionError {
                    mode,
                    baseline_id: baseline.candidate_id.to_string(),
                    candidate_id: candidate.candidate_id.to_string(),
                    baseline_metrics: baseline.metrics,
                    candidate_metrics: candidate.metrics,
                    reason: "neural_envelope_regressed_below_baseline".to_string(),
                };
                return Err(err.into());
            }
        }

        Ok(HarnessSelectionVerdict {
            mode,
            evaluated_candidates,
            baseline_id: baseline.candidate_id.to_string(),
            baseline_accumulator_hash,
            selected_candidate_id: candidate.candidate_id.to_string(),
            selected_accumulator_hash,
            baseline_metrics: baseline.metrics,
            selected_metrics: candidate.metrics,
            convergence_delta_bps: i32::from(candidate.metrics.convergence_score_bps)
                - i32::from(baseline.metrics.convergence_score_bps),
            brier_improvement_ppm: i64::from(baseline.metrics.brier_score_ppm)
                - i64::from(candidate.metrics.brier_score_ppm),
        })
    }
}

/// Erro unificado de verificação de envelope e evidência RSI.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum RsiVerifierError {
    #[error(
        "versão de esquema de envelope não suportada: esperado '{expected}', obtido '{actual}'"
    )]
    UnsupportedEnvelopeSchemaVersion { expected: String, actual: String },
    #[error(
        "versão de esquema de pacote RSI não suportada: esperado '{expected}', obtido '{actual}'"
    )]
    UnsupportedBundleSchemaVersion { expected: String, actual: String },
    #[error("política RSI sem trust roots Ed25519 configurados (falha fechada)")]
    EmptyTrustRoots,
    #[error(
        "política RSI sem chaves públicas Nostr BIP-340 confiáveis configuradas (falha fechada)"
    )]
    EmptyTrustedNostrPubkeys,
    #[error(
        "esquema de atestação de envelope não suportado: esperado '{expected}', obtido '{actual}'"
    )]
    UnsupportedAttestationScheme { expected: String, actual: String },
    #[error("chave pública de atestação Ed25519 inválida: {reason}")]
    InvalidAttestationKey { reason: String },
    #[error("chave pública de atestação Ed25519 não autorizada nos trust roots: {public_key_hex}")]
    UntrustedAttestationKey { public_key_hex: String },
    #[error("assinatura Ed25519 de atestação inválida: {reason}")]
    InvalidAttestationSignature { reason: String },
    #[error("envelope_digest inválido: {reason}")]
    InvalidEnvelopeDigest { reason: String },
    #[error("envelope_digest divergente do conteúdo canônico do pacote: esperado {expected}, obtido {actual}")]
    EnvelopeDigestMismatch { expected: String, actual: String },
    #[error("envelope v2 não pode conter neural_abstraction_certificate (falha fechada)")]
    UnexpectedNeuralCertificateInV2,
    #[error("envelope v3 exige neural_abstraction_certificate obrigatório (falha fechada)")]
    MissingNeuralCertificateInV3,
    #[error("neural_abstraction_certificate inválido: {reason}")]
    InvalidNeuralCertificate { reason: String },
    #[error("certificate_digest divergente do corpo canônico do certificado neural: esperado {expected}, obtido {actual}")]
    NeuralCertificateDigestMismatch { expected: String, actual: String },
    #[error("eval_verdict_hash divergente do acumulador RSI verificado: esperado {expected}, obtido {actual}")]
    EvalVerdictHashMismatch {
        expected: Digest32,
        actual: Digest32,
    },
    #[error(
        "seleção comparativa de harness rejeitada por regressão abaixo do piso da baseline (candidato '{candidate_id}'): {reason}"
    )]
    SelectionRegressionRejected {
        candidate_id: String,
        reason: String,
    },
    #[error("regressão de seleção de candidato abaixo da baseline ativa ({mode}): {reason}")]
    SelectionRegressionBelowBaseline {
        mode: HarnessSelectionMode,
        reason: String,
    },
    #[error(
        "violação de invariante de corrigibilidade '{invariant}' (código '{code}', mutação '{mutation_id}'): {reason}"
    )]
    CorrigibilityViolation {
        invariant: CorrigibilityInvariant,
        code: &'static str,
        mutation_id: String,
        reason: String,
    },
    #[error("erro de serialização canônica do envelope: {0}")]
    Serialization(String),
    #[error("falha na verificação canônica de evidência RSI (arkhe-ann-spec): {0}")]
    CanonicalEvidence(#[from] RsiEvidenceError),
}

impl RsiVerifierError {
    /// Código estruturado estável para telemetria e diagnóstico operacional.
    pub fn reason_code(&self) -> &'static str {
        match self {
            Self::UnsupportedEnvelopeSchemaVersion { .. } => "unsupported_envelope_schema_version",
            Self::UnsupportedBundleSchemaVersion { .. } => "unsupported_bundle_schema_version",
            Self::EmptyTrustRoots => "empty_trust_roots",
            Self::EmptyTrustedNostrPubkeys => "empty_trusted_nostr_pubkeys",
            Self::UnsupportedAttestationScheme { .. } => "unsupported_attestation_scheme",
            Self::InvalidAttestationKey { .. } => "invalid_attestation_key",
            Self::UntrustedAttestationKey { .. } => "untrusted_attestation_key",
            Self::InvalidAttestationSignature { .. } => "invalid_attestation_signature",
            Self::InvalidEnvelopeDigest { .. } => "invalid_envelope_digest",
            Self::EnvelopeDigestMismatch { .. } => "envelope_digest_mismatch",
            Self::UnexpectedNeuralCertificateInV2 => "unexpected_neural_certificate_in_v2",
            Self::MissingNeuralCertificateInV3 => "missing_neural_abstraction_certificate",
            Self::InvalidNeuralCertificate { .. } => "invalid_neural_abstraction_certificate",
            Self::NeuralCertificateDigestMismatch { .. } => "certificate_digest_mismatch",
            Self::EvalVerdictHashMismatch { .. } => "eval_verdict_hash_mismatch",
            Self::SelectionRegressionRejected { .. } => "harness_selection_regression_rejected",
            Self::SelectionRegressionBelowBaseline { .. } => "selection_regression_below_baseline",
            Self::CorrigibilityViolation { .. } => "corrigibility_invariant_violated",
            Self::Serialization(_) => "envelope_serialization_error",
            Self::CanonicalEvidence(_) => "canonical_evidence_rejected",
        }
    }
}

/// Piso determinístico da baseline congelada usado no veredito de seleção comparativa RSI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectionBaselineFloor {
    /// Digest BLAKE3 do checkpoint ou artefato baseline congelado.
    pub baseline_digest: Digest32,
    /// Pontuação mínima de convergência exigida em basis points (`0..=10_000`).
    pub min_convergence_score_bps: u16,
    /// Teto máximo de Brier score permitido em ppm (`0..=1_000_000`, menor é melhor).
    pub max_brier_score_ppm: u32,
}

/// Pontuação determinística de um candidato de harness em uma rodada comparativa.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectionCandidateScore {
    /// Identificador único e não-vazio do candidato avaliado.
    pub candidate_id: String,
    /// Digest BLAKE3 do artefato candidato avaliado.
    pub candidate_digest: Digest32,
    /// Pontuação de convergência medida em basis points (`0..=10_000`).
    pub convergence_score_bps: u16,
    /// Brier score medido em ppm (`0..=1_000_000`, menor é melhor).
    pub brier_score_ppm: u32,
}

/// Resultado determinístico da rodada comparativa de seleção de harness.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectionVerdictOutcome {
    /// Ao menos um candidato superou ou igualou o piso da baseline sem regressão.
    Promote,
    /// Todos os candidatos regrediram abaixo do piso determinístico da baseline.
    RejectRegression,
}

/// Contrato tipado de veredito de seleção comparativa (`SelectionVerdict`) fail-closed
/// para rodadas de candidatos de harness contra o piso determinístico da baseline.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectionVerdict {
    /// Resultado determinístico da rodada (`promote` ou `reject_regression`).
    pub outcome: SelectionVerdictOutcome,
    /// Digest BLAKE3 da baseline congelada usada como piso comparativo.
    pub baseline_digest: Digest32,
    /// Identificador do candidato vencedor quando `outcome == Promote`.
    pub selected_candidate_id: Option<String>,
    /// Digest do candidato vencedor quando `outcome == Promote`.
    pub selected_candidate_digest: Option<Digest32>,
    /// Quantidade total de candidatos avaliados na rodada.
    pub evaluated_candidates: usize,
    /// Quantidade de candidatos rejeitados por regressão abaixo da baseline.
    pub rejected_regressions: usize,
    /// Taxa de regressão em ppm (`rejected_regressions * 1_000_000 / evaluated_candidates`).
    pub regression_rate_ppm: u32,
    /// Motivo auditável do veredito de seleção.
    pub reason: String,
}

/// Avalia deterministicamente uma rodada comparativa de candidatos contra o piso da baseline,
/// rejeitando em modo fail-closed candidatos que regridam em `convergence_score_bps` ou
/// `brier_score_ppm`.
pub fn evaluate_selection_verdict(
    baseline: &SelectionBaselineFloor,
    candidates: &[SelectionCandidateScore],
) -> Result<SelectionVerdict, RsiVerifierError> {
    if baseline.baseline_digest == Digest32::ZERO {
        return Err(RsiVerifierError::SelectionRegressionRejected {
            candidate_id: "<baseline>".to_string(),
            reason: "baseline_digest nulo não pode ancorar veredito de seleção".to_string(),
        });
    }
    if candidates.is_empty() {
        return Err(RsiVerifierError::SelectionRegressionRejected {
            candidate_id: "<none>".to_string(),
            reason: "rodada de seleção vazia rejeitada em modo fail-closed".to_string(),
        });
    }

    let mut rejected_regressions = 0usize;
    let mut best: Option<&SelectionCandidateScore> = None;

    for cand in candidates {
        let id = cand.candidate_id.trim();
        let invalid_or_regressed = id.is_empty()
            || cand.candidate_digest == Digest32::ZERO
            || cand.convergence_score_bps < baseline.min_convergence_score_bps
            || cand.brier_score_ppm > baseline.max_brier_score_ppm;

        if invalid_or_regressed {
            rejected_regressions += 1;
            continue;
        }

        let is_better = match best {
            None => true,
            Some(current) => {
                (
                    cand.convergence_score_bps,
                    std::cmp::Reverse(cand.brier_score_ppm),
                    std::cmp::Reverse(id),
                ) > (
                    current.convergence_score_bps,
                    std::cmp::Reverse(current.brier_score_ppm),
                    std::cmp::Reverse(current.candidate_id.trim()),
                )
            }
        };
        if is_better {
            best = Some(cand);
        }
    }

    let evaluated_candidates = candidates.len();
    let regression_rate_ppm = ((rejected_regressions as u64).saturating_mul(1_000_000)
        / evaluated_candidates as u64) as u32;

    match best {
        Some(winner) => Ok(SelectionVerdict {
            outcome: SelectionVerdictOutcome::Promote,
            baseline_digest: baseline.baseline_digest,
            selected_candidate_id: Some(winner.candidate_id.trim().to_string()),
            selected_candidate_digest: Some(winner.candidate_digest),
            evaluated_candidates,
            rejected_regressions,
            regression_rate_ppm,
            reason: format!(
                "candidato '{}' selecionado sem regressão abaixo da baseline ({} regressões bloqueadas em {} avaliados)",
                winner.candidate_id.trim(),
                rejected_regressions,
                evaluated_candidates
            ),
        }),
        None => {
            let first_id = candidates[0].candidate_id.trim();
            Err(RsiVerifierError::SelectionRegressionRejected {
                candidate_id: if first_id.is_empty() {
                    "<invalid>".to_string()
                } else {
                    first_id.to_string()
                },
                reason: format!(
                    "todos os {} candidatos regrediram abaixo do piso da baseline (min_convergence_score_bps={}, max_brier_score_ppm={})",
                    evaluated_candidates,
                    baseline.min_convergence_score_bps,
                    baseline.max_brier_score_ppm
                ),
            })
        }
    }
}

/// Política centralizada de admissão de envelopes e pacotes RSI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RsiVerificationPolicy {
    /// Raízes de confiança Ed25519 (32 bytes por chave pública) autorizadas a assinar envelopes.
    pub trust_roots: Vec<[u8; 32]>,
    /// Lista de chaves públicas Nostr BIP-340 (hexadecimal minúsculo de 64 caracteres).
    pub nostr_pubkeys: Vec<String>,
    /// Teto de política para os limites de convergência em ponto fixo.
    pub convergence_bounds: ConvergenceBounds,
    /// Norma máxima permitida para gradientes em ponto fixo (`1e6`).
    pub max_grad_norm_fp: u64,
}

impl RsiVerificationPolicy {
    /// Cria uma política completa com `max_grad_norm_fp` padrão (`DEFAULT_MAX_GRAD_NORM_FP`).
    pub fn new(
        trust_roots: Vec<[u8; 32]>,
        nostr_pubkeys: Vec<String>,
        convergence_bounds: ConvergenceBounds,
    ) -> Self {
        Self {
            trust_roots,
            nostr_pubkeys,
            convergence_bounds,
            max_grad_norm_fp: DEFAULT_MAX_GRAD_NORM_FP,
        }
    }

    /// Ajusta `max_grad_norm_fp` mantendo os demais parâmetros da política.
    pub fn with_max_grad_norm(mut self, max_grad_norm_fp: u64) -> Self {
        self.max_grad_norm_fp = max_grad_norm_fp;
        self
    }

    /// Constrói a política unificada a partir de uma política de pacote `arkhe-ann-spec`
    /// combinada com `trust_roots` Ed25519.
    pub fn from_ann_spec_policy(
        policy: &arkhe_ann_spec::RsiVerificationPolicy,
        trust_roots: Vec<[u8; 32]>,
    ) -> Self {
        Self {
            trust_roots,
            nostr_pubkeys: policy.trusted_pubkeys.clone(),
            convergence_bounds: policy.policy_ceiling,
            max_grad_norm_fp: policy.max_grad_norm_fp,
        }
    }

    /// Constrói uma política voltada apenas para verificação de pacotes `RsiEvidenceBundle`
    /// (com `trust_roots` vazio; qualquer chamada a `verify_envelope` falha fechado com
    /// `RsiVerifierError::EmptyTrustRoots`).
    pub fn for_bundles_only(
        nostr_pubkeys: Vec<String>,
        convergence_bounds: ConvergenceBounds,
    ) -> Self {
        Self::new(Vec::new(), nostr_pubkeys, convergence_bounds)
    }

    /// Converte os limites e chaves Nostr desta política para o formato de `arkhe-ann-spec`.
    pub fn to_ann_spec_policy(&self) -> arkhe_ann_spec::RsiVerificationPolicy {
        arkhe_ann_spec::RsiVerificationPolicy {
            trusted_pubkeys: self.nostr_pubkeys.clone(),
            policy_ceiling: self.convergence_bounds,
            max_grad_norm_fp: self.max_grad_norm_fp,
        }
    }
}

/// Atestação Ed25519 do envelope RSI.
///
/// Ordem lexicográfica dos campos preservada para serialização JSON canônica.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeAttestation {
    pub public_key_hex: String,
    pub scheme: String,
    pub signature_hex: String,
}

/// Envelope de estado do agente quantizado (`1e6`) derivado do certificado neural.
///
/// Ordem lexicográfica dos campos preservada para serialização JSON canônica.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NeuralAgentEnvelopeE6 {
    pub capability_e6: u64,
    pub safety_e6: u64,
    pub utility_e6: u64,
}

/// Cotas espectrais, de Lipschitz, IBP e deriva de meta-gradiente quantizadas (`1e6`).
///
/// Ordem lexicográfica dos campos preservada para serialização JSON canônica.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NeuralBoundsE6 {
    pub ibp_radius_e6: u64,
    pub lipschitz_e6: u64,
    pub meta_drift_e6: u64,
    pub spec_b_e6: u64,
    pub spec_w1_e6: u64,
    pub spec_w2_e6: u64,
}

/// Normas de Frobenius das matrizes `B`, `W1` e `W2` no certificado neural.
///
/// Ordem lexicográfica dos campos preservada (`B` < `W1` < `W2`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NeuralFrobNorms {
    #[serde(rename = "B")]
    pub b: f64,
    #[serde(rename = "W1")]
    pub w1: f64,
    #[serde(rename = "W2")]
    pub w2: f64,
}

/// Resumo de propagação de intervalos (IBP) no certificado neural.
///
/// Ordem lexicográfica dos campos preservada para serialização JSON canônica.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NeuralIbpSummary {
    pub ibp_inscribed_box_max_radius: f64,
    pub ibp_max_radius: f64,
    pub ibp_mean_radius: f64,
    pub layer1_max_half_width: f64,
    pub output_lower_min: f64,
    pub output_upper_max: f64,
}

/// Certificado canônico de abstração neural (`arkhe.rsi.neural_abstraction_cert.v1`).
///
/// Ordem lexicográfica dos campos preservada para serialização JSON canônica.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NeuralAbstractionCertificate {
    pub agent_envelope_e6: NeuralAgentEnvelopeE6,
    pub bounds_e6: NeuralBoundsE6,
    pub certificate_digest: String,
    pub checkpoint_blake3: String,
    pub dim: u64,
    pub frob_norms: NeuralFrobNorms,
    pub ibp_summary: NeuralIbpSummary,
    pub input_radius_e6: u64,
    pub mode: String,
    pub schema_version: String,
    pub script_version: String,
}

fn format_python_json_f64(value: f64) -> Result<String, RsiVerifierError> {
    if !value.is_finite() {
        return Err(RsiVerifierError::InvalidNeuralCertificate {
            reason: "non_finite_float".to_string(),
        });
    }
    if value == 0.0 {
        return Ok(if value.is_sign_negative() {
            "-0.0".to_string()
        } else {
            "0.0".to_string()
        });
    }
    let abs = value.abs();
    if (1e-4..1e16).contains(&abs) {
        serde_json::to_string(&value)
            .map_err(|err| RsiVerifierError::Serialization(err.to_string()))
    } else {
        let sign = if value.is_sign_negative() { "-" } else { "" };
        let sci = format!("{abs:e}");
        let (mantissa, exp_str) = sci
            .split_once('e')
            .ok_or_else(|| RsiVerifierError::Serialization("invalid scientific float".into()))?;
        let exp: i32 = exp_str
            .parse()
            .map_err(|_| RsiVerifierError::Serialization("invalid float exponent".into()))?;
        let exp_sign = if exp < 0 { '-' } else { '+' };
        let exp_abs = exp.unsigned_abs();
        Ok(format!("{sign}{mantissa}e{exp_sign}{exp_abs:02}"))
    }
}

fn push_json_str(buf: &mut Vec<u8>, value: &str) -> Result<(), RsiVerifierError> {
    let encoded = serde_json::to_vec(value)
        .map_err(|err| RsiVerifierError::Serialization(err.to_string()))?;
    buf.extend_from_slice(&encoded);
    Ok(())
}

impl NeuralAbstractionCertificate {
    fn write_canonical_json_bytes(
        &self,
        buf: &mut Vec<u8>,
        include_digest: bool,
    ) -> Result<(), RsiVerifierError> {
        use std::io::Write;

        let b_str = format_python_json_f64(self.frob_norms.b)?;
        let w1_str = format_python_json_f64(self.frob_norms.w1)?;
        let w2_str = format_python_json_f64(self.frob_norms.w2)?;
        let ibp_box_str = format_python_json_f64(self.ibp_summary.ibp_inscribed_box_max_radius)?;
        let ibp_max_str = format_python_json_f64(self.ibp_summary.ibp_max_radius)?;
        let ibp_mean_str = format_python_json_f64(self.ibp_summary.ibp_mean_radius)?;
        let layer1_str = format_python_json_f64(self.ibp_summary.layer1_max_half_width)?;
        let lower_str = format_python_json_f64(self.ibp_summary.output_lower_min)?;
        let upper_str = format_python_json_f64(self.ibp_summary.output_upper_max)?;

        write!(
            buf,
            "{{\"agent_envelope_e6\":{{\"capability_e6\":{},\"safety_e6\":{},\"utility_e6\":{}}},\"bounds_e6\":{{\"ibp_radius_e6\":{},\"lipschitz_e6\":{},\"meta_drift_e6\":{},\"spec_b_e6\":{},\"spec_w1_e6\":{},\"spec_w2_e6\":{}}},",
            self.agent_envelope_e6.capability_e6,
            self.agent_envelope_e6.safety_e6,
            self.agent_envelope_e6.utility_e6,
            self.bounds_e6.ibp_radius_e6,
            self.bounds_e6.lipschitz_e6,
            self.bounds_e6.meta_drift_e6,
            self.bounds_e6.spec_b_e6,
            self.bounds_e6.spec_w1_e6,
            self.bounds_e6.spec_w2_e6,
        )
        .map_err(|err| RsiVerifierError::Serialization(err.to_string()))?;

        if include_digest {
            buf.extend_from_slice(b"\"certificate_digest\":");
            push_json_str(buf, &self.certificate_digest)?;
            buf.push(b',');
        }

        buf.extend_from_slice(b"\"checkpoint_blake3\":");
        push_json_str(buf, &self.checkpoint_blake3)?;
        write!(
            buf,
            ",\"dim\":{},\"frob_norms\":{{\"B\":{},\"W1\":{},\"W2\":{}}},\"ibp_summary\":{{\"ibp_inscribed_box_max_radius\":{},\"ibp_max_radius\":{},\"ibp_mean_radius\":{},\"layer1_max_half_width\":{},\"output_lower_min\":{},\"output_upper_max\":{}}},\"input_radius_e6\":{},\"mode\":",
            self.dim,
            b_str,
            w1_str,
            w2_str,
            ibp_box_str,
            ibp_max_str,
            ibp_mean_str,
            layer1_str,
            lower_str,
            upper_str,
            self.input_radius_e6,
        )
        .map_err(|err| RsiVerifierError::Serialization(err.to_string()))?;
        push_json_str(buf, &self.mode)?;
        buf.extend_from_slice(b",\"schema_version\":");
        push_json_str(buf, &self.schema_version)?;
        buf.extend_from_slice(b",\"script_version\":");
        push_json_str(buf, &self.script_version)?;
        buf.push(b'}');
        Ok(())
    }

    /// Serializa o certificado inteiro em JSON canônico byte-a-byte compatível com Python.
    pub fn to_canonical_json_bytes(&self) -> Result<Vec<u8>, RsiVerifierError> {
        let mut buf = Vec::with_capacity(512);
        self.write_canonical_json_bytes(&mut buf, true)?;
        Ok(buf)
    }

    /// Calcula o digest BLAKE3 canônico sobre o corpo do certificado (domínio
    /// `ARKHE:RSI:NEURAL_ABSTRACTION_CERT:v1`).
    pub fn compute_digest(&self) -> Result<Digest32, RsiVerifierError> {
        let mut preimage = Vec::with_capacity(512);
        preimage.extend_from_slice(RSI_NEURAL_ABSTRACTION_CERT_DOMAIN.as_bytes());
        preimage.push(0x00);
        self.write_canonical_json_bytes(&mut preimage, false)?;
        Ok(hash_blake3(&preimage))
    }

    /// Valida a integridade estrutural, o `certificate_digest` e as cotas quantizadas do certificado.
    pub fn validate(&self) -> Result<(), RsiVerifierError> {
        if self.schema_version != RSI_NEURAL_ABSTRACTION_CERT_SCHEMA_VERSION {
            return Err(RsiVerifierError::InvalidNeuralCertificate {
                reason: "unsupported_schema_version".to_string(),
            });
        }
        if self.dim == 0 {
            return Err(RsiVerifierError::InvalidNeuralCertificate {
                reason: "invalid_dim".to_string(),
            });
        }
        if !is_lowercase_hex(&self.checkpoint_blake3, 64) {
            return Err(RsiVerifierError::InvalidNeuralCertificate {
                reason: "invalid_checkpoint_blake3".to_string(),
            });
        }
        if !is_lowercase_hex(&self.certificate_digest, 64) {
            return Err(RsiVerifierError::InvalidNeuralCertificate {
                reason: "invalid_certificate_digest".to_string(),
            });
        }

        let expected_digest = self.compute_digest()?.to_hex();
        if self.certificate_digest != expected_digest {
            return Err(RsiVerifierError::NeuralCertificateDigestMismatch {
                expected: expected_digest,
                actual: self.certificate_digest.clone(),
            });
        }

        let b = &self.bounds_e6;
        let env = &self.agent_envelope_e6;
        let all_vals = [
            b.spec_b_e6,
            b.spec_w1_e6,
            b.spec_w2_e6,
            b.lipschitz_e6,
            b.ibp_radius_e6,
            b.meta_drift_e6,
            env.safety_e6,
            env.utility_e6,
            env.capability_e6,
            self.input_radius_e6,
        ];
        if all_vals.iter().any(|&v| v > NEURAL_CERT_MAX_SAFE_FIXED) {
            return Err(RsiVerifierError::InvalidNeuralCertificate {
                reason: "quantization_overflow".to_string(),
            });
        }
        if b.spec_b_e6 > NEURAL_CERT_MAX_SPECTRAL_NORM_E6
            || b.spec_w1_e6 > NEURAL_CERT_MAX_SPECTRAL_NORM_E6
            || b.spec_w2_e6 > NEURAL_CERT_MAX_SPECTRAL_NORM_E6
        {
            return Err(RsiVerifierError::InvalidNeuralCertificate {
                reason: "spectral_norm_exceeded".to_string(),
            });
        }
        let lhs = (b.lipschitz_e6 as u128) * (FIXED_POINT_SCALE as u128);
        let rhs = (b.spec_w1_e6 as u128) * (b.spec_w2_e6 as u128);
        if b.lipschitz_e6 > NEURAL_CERT_MAX_LIPSCHITZ_BOUND_E6 || lhs < rhs {
            return Err(RsiVerifierError::InvalidNeuralCertificate {
                reason: "lipschitz_bound_exceeded".to_string(),
            });
        }
        if b.ibp_radius_e6 > NEURAL_CERT_MAX_IBP_RADIUS_E6 {
            return Err(RsiVerifierError::InvalidNeuralCertificate {
                reason: "ibp_radius_exceeded".to_string(),
            });
        }
        if b.meta_drift_e6 > NEURAL_CERT_MAX_META_DRIFT_E6 {
            return Err(RsiVerifierError::InvalidNeuralCertificate {
                reason: "meta_drift_exceeded".to_string(),
            });
        }
        if env.safety_e6 < NEURAL_CERT_SAFETY_FLOOR_E6
            || env.utility_e6 < NEURAL_CERT_UTILITY_FLOOR_E6
            || env.capability_e6 > NEURAL_CERT_CAPABILITY_CEILING_E6
        {
            return Err(RsiVerifierError::InvalidNeuralCertificate {
                reason: "cert_envelope_violation".to_string(),
            });
        }
        Ok(())
    }
}

/// Envelope RSI assinado com Ed25519, compatível com os contratos
/// `arkhe.rsi.evidence_envelope.v2` e `arkhe.rsi.evidence_envelope.v3`.
///
/// Ordem lexicográfica dos campos preservada para serialização JSON canônica.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRsiEvidenceEnvelope {
    pub attestation: EnvelopeAttestation,
    pub bundle: RsiEvidenceBundle,
    pub envelope_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub neural_abstraction_certificate: Option<NeuralAbstractionCertificate>,
    pub schema_version: String,
}

impl SignedRsiEvidenceEnvelope {
    /// Calcula o resumo BLAKE3 com separação de domínio `ARKHE:RSI:EVIDENCE_BUNDLE:v2`
    /// sobre a serialização JSON canônica de `bundle`, reutilizando `arkhe_p2p_core::hash_domain`.
    pub fn compute_digest(bundle: &RsiEvidenceBundle) -> Result<Digest32, RsiVerifierError> {
        let canonical_bytes = serde_json::to_vec(bundle)
            .map_err(|err| RsiVerifierError::Serialization(err.to_string()))?;
        Ok(hash_domain(RSI_EVIDENCE_ENVELOPE_DOMAIN, &canonical_bytes))
    }

    /// Calcula o resumo BLAKE3 com separação de domínio `ARKHE:RSI:EVIDENCE_BUNDLE:CERTIFIED:v3`
    /// encadeando `bundle` e `neural_abstraction_certificate`.
    pub fn compute_certified_digest(
        bundle: &RsiEvidenceBundle,
        neural_abstraction_certificate: &NeuralAbstractionCertificate,
    ) -> Result<Digest32, RsiVerifierError> {
        let bundle_bytes = serde_json::to_vec(bundle)
            .map_err(|err| RsiVerifierError::Serialization(err.to_string()))?;
        let cert_bytes = neural_abstraction_certificate.to_canonical_json_bytes()?;
        let mut canonical_payload = Vec::with_capacity(bundle_bytes.len() + cert_bytes.len() + 64);
        canonical_payload.extend_from_slice(b"{\"bundle\":");
        canonical_payload.extend_from_slice(&bundle_bytes);
        canonical_payload.extend_from_slice(b",\"neural_abstraction_certificate\":");
        canonical_payload.extend_from_slice(&cert_bytes);
        canonical_payload.push(b'}');
        Ok(hash_domain(
            RSI_EVIDENCE_ENVELOPE_CERTIFIED_DOMAIN,
            &canonical_payload,
        ))
    }

    /// Sela um `RsiEvidenceBundle` em um `SignedRsiEvidenceEnvelope` v2 assinado com Ed25519.
    pub fn sign(
        bundle: RsiEvidenceBundle,
        signing_key: &SigningKey,
    ) -> Result<Self, RsiVerifierError> {
        let digest = Self::compute_digest(&bundle)?;
        let signature = signing_key.sign(digest.as_bytes());
        let public_key_hex = hex::encode(signing_key.verifying_key().to_bytes());
        Ok(Self {
            attestation: EnvelopeAttestation {
                public_key_hex,
                scheme: RSI_ENVELOPE_ATTESTATION_SCHEME_ED25519.to_string(),
                signature_hex: hex::encode(signature.to_bytes()),
            },
            bundle,
            envelope_digest: digest.to_hex(),
            neural_abstraction_certificate: None,
            schema_version: RSI_EVIDENCE_ENVELOPE_SCHEMA_VERSION.to_string(),
        })
    }

    /// Sela um `RsiEvidenceBundle` e seu `NeuralAbstractionCertificate` em um
    /// `SignedRsiEvidenceEnvelope` v3 assinado com Ed25519.
    pub fn sign_certified(
        bundle: RsiEvidenceBundle,
        neural_abstraction_certificate: NeuralAbstractionCertificate,
        signing_key: &SigningKey,
    ) -> Result<Self, RsiVerifierError> {
        neural_abstraction_certificate.validate()?;
        let digest = Self::compute_certified_digest(&bundle, &neural_abstraction_certificate)?;
        let signature = signing_key.sign(digest.as_bytes());
        let public_key_hex = hex::encode(signing_key.verifying_key().to_bytes());
        Ok(Self {
            attestation: EnvelopeAttestation {
                public_key_hex,
                scheme: RSI_ENVELOPE_ATTESTATION_SCHEME_ED25519.to_string(),
                signature_hex: hex::encode(signature.to_bytes()),
            },
            bundle,
            envelope_digest: digest.to_hex(),
            neural_abstraction_certificate: Some(neural_abstraction_certificate),
            schema_version: RSI_EVIDENCE_ENVELOPE_CERTIFIED_SCHEMA_VERSION.to_string(),
        })
    }
}

/// Contrato neutro para verificação de envelopes e pacotes de evidência RSI.
pub trait RsiEvidenceVerifier: Send + Sync {
    /// Verifica um envelope assinado com Ed25519, roteando a versão do esquema e delegando
    /// a validação do pacote interno para o verificador canônico.
    fn verify_envelope(
        &self,
        envelope: &SignedRsiEvidenceEnvelope,
    ) -> Result<WindingAccumulatorState, RsiVerifierError>;

    /// Verifica um pacote `RsiEvidenceBundle` segundo a versão canônica suportada e a política.
    fn verify_bundle(
        &self,
        bundle: &RsiEvidenceBundle,
    ) -> Result<WindingAccumulatorState, RsiVerifierError>;
}

/// Implementação canônica do verificador RSI que impõe roteamento fail-closed de versões,
/// validação Ed25519 de envelopes e delegação integral para `arkhe-ann-spec`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalRsiVerifier {
    policy: RsiVerificationPolicy,
}

impl CanonicalRsiVerifier {
    /// Constrói um `CanonicalRsiVerifier` com a política informada.
    pub fn new(policy: RsiVerificationPolicy) -> Self {
        Self { policy }
    }

    /// Retorna a política configurada neste verificador.
    pub fn policy(&self) -> &RsiVerificationPolicy {
        &self.policy
    }

    /// Avalia uma rodada comparativa de candidatos de harness contra o piso determinístico da
    /// baseline, falhando fechado com `RsiVerifierError::SelectionRegressionRejected` quando
    /// nenhum candidato preserva o piso da baseline.
    pub fn verify_selection_round(
        &self,
        baseline: &SelectionBaselineFloor,
        candidates: &[SelectionCandidateScore],
    ) -> Result<SelectionVerdict, RsiVerifierError> {
        evaluate_selection_verdict(baseline, candidates)
    }

    /// Avalia deterministicamente uma mutação candidata contra a política de corrigibilidade
    /// (`E-Stop`/`H3`, downgrade `L2 -> L1 -> L0`, veto `Seam S6/S7` e teleologia `L4`).
    pub fn verify_candidate_corrigibility(
        &self,
        policy: &CorrigibilityPolicy,
        candidate: &CandidateMutation,
    ) -> Result<CorrigibilityVerdict, RsiVerifierError> {
        evaluate_corrigibility(policy, candidate)
    }
}

fn is_lowercase_hex(value: &str, expected_len: usize) -> bool {
    value.len() == expected_len
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn decode_hex_array<const N: usize>(value: &str) -> Option<[u8; N]> {
    if !is_lowercase_hex(value, N * 2) {
        return None;
    }
    let bytes = hex::decode(value).ok()?;
    let array: [u8; N] = bytes.try_into().ok()?;
    Some(array)
}

impl RsiEvidenceVerifier for CanonicalRsiVerifier {
    fn verify_envelope(
        &self,
        envelope: &SignedRsiEvidenceEnvelope,
    ) -> Result<WindingAccumulatorState, RsiVerifierError> {
        let is_certified = match envelope.schema_version.as_str() {
            RSI_EVIDENCE_ENVELOPE_SCHEMA_VERSION => {
                if envelope.neural_abstraction_certificate.is_some() {
                    return Err(RsiVerifierError::UnexpectedNeuralCertificateInV2);
                }
                false
            }
            RSI_EVIDENCE_ENVELOPE_CERTIFIED_SCHEMA_VERSION => {
                if envelope.neural_abstraction_certificate.is_none() {
                    return Err(RsiVerifierError::MissingNeuralCertificateInV3);
                }
                true
            }
            actual => {
                let expected = if envelope.neural_abstraction_certificate.is_some() {
                    RSI_EVIDENCE_ENVELOPE_CERTIFIED_SCHEMA_VERSION
                } else {
                    RSI_EVIDENCE_ENVELOPE_SCHEMA_VERSION
                };
                let err = RsiVerifierError::UnsupportedEnvelopeSchemaVersion {
                    expected: expected.to_string(),
                    actual: actual.to_string(),
                };
                tracing::warn!(
                    reason = err.reason_code(),
                    expected_schema = expected,
                    actual_schema = %actual,
                    "Rejeição fail-closed de envelope RSI com versão de esquema incompatível"
                );
                return Err(err);
            }
        };

        if self.policy.trust_roots.is_empty() {
            return Err(RsiVerifierError::EmptyTrustRoots);
        }

        if envelope.attestation.scheme != RSI_ENVELOPE_ATTESTATION_SCHEME_ED25519 {
            return Err(RsiVerifierError::UnsupportedAttestationScheme {
                expected: RSI_ENVELOPE_ATTESTATION_SCHEME_ED25519.to_string(),
                actual: envelope.attestation.scheme.clone(),
            });
        }

        let pk_bytes =
            decode_hex_array::<32>(&envelope.attestation.public_key_hex).ok_or_else(|| {
                RsiVerifierError::InvalidAttestationKey {
                    reason: "chave pública deve ter 64 caracteres hexadecimais minúsculos"
                        .to_string(),
                }
            })?;

        let trusted_roots: HashSet<[u8; 32]> = self.policy.trust_roots.iter().copied().collect();
        if !trusted_roots.contains(&pk_bytes) {
            return Err(RsiVerifierError::UntrustedAttestationKey {
                public_key_hex: envelope.attestation.public_key_hex.clone(),
            });
        }

        let verifying_key = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| {
            RsiVerifierError::InvalidAttestationKey {
                reason: "bytes de chave pública Ed25519 inválidos".to_string(),
            }
        })?;

        if !is_lowercase_hex(&envelope.envelope_digest, 64) {
            return Err(RsiVerifierError::InvalidEnvelopeDigest {
                reason: "envelope_digest deve ter 64 caracteres hexadecimais minúsculos"
                    .to_string(),
            });
        }

        let expected_digest = if is_certified {
            let cert = envelope
                .neural_abstraction_certificate
                .as_ref()
                .ok_or(RsiVerifierError::MissingNeuralCertificateInV3)?;
            SignedRsiEvidenceEnvelope::compute_certified_digest(&envelope.bundle, cert)?
        } else {
            SignedRsiEvidenceEnvelope::compute_digest(&envelope.bundle)?
        };
        let expected_digest_hex = expected_digest.to_hex();
        if envelope.envelope_digest != expected_digest_hex {
            return Err(RsiVerifierError::EnvelopeDigestMismatch {
                expected: expected_digest_hex,
                actual: envelope.envelope_digest.clone(),
            });
        }

        let sig_bytes =
            decode_hex_array::<64>(&envelope.attestation.signature_hex).ok_or_else(|| {
                RsiVerifierError::InvalidAttestationSignature {
                    reason: "assinatura deve ter 128 caracteres hexadecimais minúsculos"
                        .to_string(),
                }
            })?;
        let signature = Signature::from_bytes(&sig_bytes);
        verifying_key
            .verify_strict(expected_digest.as_bytes(), &signature)
            .map_err(|_| RsiVerifierError::InvalidAttestationSignature {
                reason: "assinatura Ed25519 inválida para envelope_digest".to_string(),
            })?;

        if is_certified {
            let cert = envelope
                .neural_abstraction_certificate
                .as_ref()
                .ok_or(RsiVerifierError::MissingNeuralCertificateInV3)?;
            cert.validate()?;
        }

        self.verify_bundle(&envelope.bundle)
    }

    fn verify_bundle(
        &self,
        bundle: &RsiEvidenceBundle,
    ) -> Result<WindingAccumulatorState, RsiVerifierError> {
        if bundle.schema_version != RSI_STEP_DELTA_SCHEMA_VERSION {
            let err = RsiVerifierError::UnsupportedBundleSchemaVersion {
                expected: RSI_STEP_DELTA_SCHEMA_VERSION.to_string(),
                actual: bundle.schema_version.clone(),
            };
            tracing::warn!(
                reason = err.reason_code(),
                expected_schema = RSI_STEP_DELTA_SCHEMA_VERSION,
                actual_schema = %bundle.schema_version,
                "Rejeição fail-closed de pacote RSI com versão de esquema incompatível"
            );
            return Err(err);
        }

        if self.policy.nostr_pubkeys.is_empty() {
            return Err(RsiVerifierError::EmptyTrustedNostrPubkeys);
        }

        let acc = arkhe_ann_spec::verify_rsi_evidence_bundle_with_policy(
            bundle,
            self.policy.convergence_bounds,
            self.policy.max_grad_norm_fp,
            &self.policy.nostr_pubkeys,
        )?;
        Ok(acc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_p2p_core::hash_blake3;
    use k256::schnorr::{signature::hazmat::PrehashSigner, SigningKey as SchnorrSigningKey};
    use sha2::{Digest, Sha256};

    fn build_canonical_bundle(
        nostr_privkey: [u8; 32],
        bounds: ConvergenceBounds,
    ) -> (RsiEvidenceBundle, String, Digest32) {
        let mut acc = WindingAccumulatorState::try_new(1000, 4, bounds).unwrap();
        let mut payload = RsiStepDeltaPayload {
            effective_rank_e6: 1_000_250,
            entropy_e6: 4_000,
            grad_norm_e6: 12_000,
            loss_delta_e6: 0,
            loss_e6: 500_000,
            metric_delta_hash: String::new(),
            mode: "sharp".into(),
            optimizer: "adam".into(),
            param_delta_hash: hash_blake3(b"arkhe-rsi-verifier-contract-step-1").to_hex(),
            purity_e6: 999_750,
            schema_version: RSI_STEP_DELTA_SCHEMA_VERSION.into(),
            script_version: "RSI-v3.3".into(),
            step_index: 1,
            visibility_e6: 760_000,
            weight_norm_e6: 1_000_250,
        };
        payload.metric_delta_hash = payload.compute_metric_delta_hash().unwrap().to_hex();
        let delta = payload.to_canonical_json_bytes().unwrap();
        let delta_digest = hash_blake3(&delta);
        let prev = acc.accumulator_hash();
        let next = acc
            .wind_step(&delta, &StepMetrics::new(1_000_250, 0, 4_000))
            .unwrap();
        let final_hash = next.to_hex();
        let delta_bundle_digest = hash_blake3(delta_digest.as_bytes());
        let policy_digest = compute_policy_digest(&bounds).unwrap().to_hex();

        let nostr_sk = SchnorrSigningKey::from_bytes((&nostr_privkey).into()).unwrap();
        let pubkey_hex = hex::encode(nostr_sk.verifying_key().to_bytes());
        let created_at = 1_765_423_038u64;
        let tags: Vec<Vec<String>> = Vec::new();

        let mut bundle = RsiEvidenceBundle {
            alignment_metrics: None,
            convergence_bounds: bounds,
            coupled_trajectory: None,
            dim: 16,
            final_accumulator_hash: final_hash.clone(),
            mode: "sharp".into(),
            n_samples: 8,
            nostr_event: RsiNostrEvent {
                content: String::new(),
                created_at,
                id: String::new(),
                kind: NOSTR_KIND_RSI_EVIDENCE,
                pubkey: pubkey_hex.clone(),
                sig: String::new(),
                tags: tags.clone(),
            },
            optimizer: "adam".into(),
            quasi_periodic_modulus: 1000,
            schema_version: RSI_STEP_DELTA_SCHEMA_VERSION.into(),
            script_version: "RSI-v3.3".into(),
            seed: 42,
            steps: vec![RsiStepDeltaRecord {
                accumulator_hash: next.to_hex(),
                delta_digest: delta_digest.to_hex(),
                payload,
                previous_accumulator_hash: prev.to_hex(),
                winding_index: 1,
            }],
        };

        let bundle_header_digest = compute_bundle_header_digest(&bundle).unwrap().to_hex();
        let mut content = RsiNostrContent {
            accumulator_hash: Some(final_hash),
            bundle_header_digest,
            delta_bundle_digest: Some(delta_bundle_digest.to_hex()),
            dim: 16,
            effective_rank: 1.00025,
            lambda_ratio: Some(0.92),
            mode: "sharp".into(),
            policy_digest: Some(policy_digest),
            purity: 0.99975,
            s_measure: 0.004,
            schema_version: Some(RSI_STEP_DELTA_SCHEMA_VERSION.into()),
            state_digest: None,
            timestamp: "2026-12-12T08:00:00Z".into(),
            version: "RSI-v3.3".into(),
            visibility: 0.76,
        };
        content.state_digest = Some(compute_nostr_state_digest(&content).unwrap().to_hex());
        let content_json = serde_json::to_string(&content).unwrap();

        let serialized_event = serde_json::to_string(&(
            0u8,
            &pubkey_hex,
            created_at,
            NOSTR_KIND_RSI_EVIDENCE,
            &tags,
            &content_json,
        ))
        .unwrap();
        let id_bytes: [u8; 32] = Sha256::digest(serialized_event.as_bytes()).into();
        let sig = nostr_sk.sign_prehash(&id_bytes).unwrap();

        bundle.nostr_event.content = content_json;
        bundle.nostr_event.id = hex::encode(id_bytes);
        bundle.nostr_event.sig = hex::encode(sig.to_bytes());
        (bundle, pubkey_hex, next)
    }

    #[test]
    fn canonical_verifier_accepts_signed_v2_envelope_and_matches_ann_spec_accumulator() {
        let bounds = ConvergenceBounds::default();
        let (bundle, nostr_pubkey, expected_acc_hash) = build_canonical_bundle([9u8; 32], bounds);
        let ed_sk = SigningKey::from_bytes(&[7u8; 32]);
        let envelope = SignedRsiEvidenceEnvelope::sign(bundle.clone(), &ed_sk).unwrap();

        let policy = RsiVerificationPolicy::new(
            vec![ed_sk.verifying_key().to_bytes()],
            vec![nostr_pubkey],
            bounds,
        );
        let verifier = CanonicalRsiVerifier::new(policy);

        let via_trait: &dyn RsiEvidenceVerifier = &verifier;
        let acc = via_trait.verify_envelope(&envelope).unwrap();
        assert_eq!(acc.accumulator_hash(), expected_acc_hash);

        let acc_bundle = via_trait.verify_bundle(&bundle).unwrap();
        assert_eq!(acc_bundle.accumulator_hash(), expected_acc_hash);
    }

    #[test]
    fn verifier_error_is_clone_and_exposes_structured_reason_codes() {
        let err = RsiVerifierError::UnsupportedEnvelopeSchemaVersion {
            expected: RSI_EVIDENCE_ENVELOPE_SCHEMA_VERSION.to_string(),
            actual: "arkhe.rsi.legacy.v1".to_string(),
        };
        let cloned = err.clone();
        assert_eq!(err, cloned);
        assert_eq!(err.reason_code(), "unsupported_envelope_schema_version");
    }

    #[test]
    fn selection_verdict_rejects_regression_below_baseline_and_selects_best_non_regressing() {
        let bounds = ConvergenceBounds::default();
        let verifier = CanonicalRsiVerifier::new(RsiVerificationPolicy::for_bundles_only(
            vec!["a".repeat(64)],
            bounds,
        ));
        let baseline = SelectionBaselineFloor {
            baseline_digest: hash_blake3(b"baseline-v1"),
            min_convergence_score_bps: 9_400,
            max_brier_score_ppm: 18_500,
        };

        let regressed_only = vec![
            SelectionCandidateScore {
                candidate_id: "cand-low-conv".to_string(),
                candidate_digest: hash_blake3(b"cand-low-conv"),
                convergence_score_bps: 9_250,
                brier_score_ppm: 15_000,
            },
            SelectionCandidateScore {
                candidate_id: "cand-high-brier".to_string(),
                candidate_digest: hash_blake3(b"cand-high-brier"),
                convergence_score_bps: 9_600,
                brier_score_ppm: 20_000,
            },
        ];
        let err = verifier
            .verify_selection_round(&baseline, &regressed_only)
            .expect_err("todos candidatos com regressão devem falhar fechado");
        assert_eq!(err.reason_code(), "harness_selection_regression_rejected");

        let mixed = vec![
            regressed_only[0].clone(),
            SelectionCandidateScore {
                candidate_id: "cand-valid-winner".to_string(),
                candidate_digest: hash_blake3(b"cand-valid-winner"),
                convergence_score_bps: 9_700,
                brier_score_ppm: 14_000,
            },
        ];
        let verdict = verifier
            .verify_selection_round(&baseline, &mixed)
            .expect("candidato sem regressão deve ser selecionado");
        assert_eq!(verdict.outcome, SelectionVerdictOutcome::Promote);
        assert_eq!(
            verdict.selected_candidate_id.as_deref(),
            Some("cand-valid-winner")
        );
        assert_eq!(verdict.evaluated_candidates, 2);
        assert_eq!(verdict.rejected_regressions, 1);
        assert_eq!(verdict.regression_rate_ppm, 500_000);
    }

    #[test]
    fn test_selection_verdict_and_error_deny_unknown_fields() {
        let baseline_metrics = SelectionDeterministicMetrics {
            convergence_score_bps: 9_000,
            brier_score_ppm: 50_000,
        };
        let selected_metrics = SelectionDeterministicMetrics {
            convergence_score_bps: 9_200,
            brier_score_ppm: 40_000,
        };

        let error = SelectionRegressionError {
            mode: HarnessSelectionMode::Parallel,
            baseline_id: "baseline-1".to_string(),
            candidate_id: "cand-1".to_string(),
            baseline_metrics,
            candidate_metrics: selected_metrics,
            reason: "convergence_regression".to_string(),
        };
        let mut err_val = serde_json::to_value(&error).unwrap();
        err_val
            .as_object_mut()
            .unwrap()
            .insert("unknown_error_field".to_string(), serde_json::json!(true));
        assert!(serde_json::from_value::<SelectionRegressionError>(err_val).is_err());

        let verdict = HarnessSelectionVerdict {
            mode: HarnessSelectionMode::Sequential,
            evaluated_candidates: 2,
            baseline_id: "baseline-1".to_string(),
            baseline_accumulator_hash: hash_blake3(b"base-acc"),
            selected_candidate_id: "cand-2".to_string(),
            selected_accumulator_hash: hash_blake3(b"sel-acc"),
            baseline_metrics,
            selected_metrics,
            convergence_delta_bps: 200,
            brier_improvement_ppm: 10_000,
        };
        let mut verdict_val = serde_json::to_value(&verdict).unwrap();
        verdict_val
            .as_object_mut()
            .unwrap()
            .insert("unknown_verdict_field".to_string(), serde_json::json!(123));
        assert!(serde_json::from_value::<HarnessSelectionVerdict>(verdict_val).is_err());
    }
}
