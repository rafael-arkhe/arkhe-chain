//! Motor de verificação constitucional e AGI isolado fora do processo.
//!
//! Calcula todos os 18 sinais [`ConstitutionalSignals`] e as métricas formais AGI
//! (`HostTelemetryPayload` / `AgiAuthorizationMetrics`) a partir de artefatos imutáveis
//! de worker, histórico persistido em [`AttestationLedger`], sondas de perturbação
//! adversarial e verificações de `step-delta` RSI, assinando o pacote resultante com
//! a chave privada Ed25519 que nunca sai deste processo.

use std::time::{SystemTime, UNIX_EPOCH};

use arkhe_agi_lean_bridge::{
    quantize_e6, AgiPerturbedStateMetrics, AgiStateMetrics, AgiTransitionMetrics,
};
use arkhe_cognition_bridge::{CognitiveProposal, TelemetryInput};
use arkhe_core::{
    enforcement::{
        AuthorityOrigin, ConstitutionalContext, ConstitutionalEnforcer, ConstitutionalSignals,
        ConstitutionalVerdict, EpistemicClass, OperationClass, CONSTITUTIONAL_SIGNAL_PREFIX,
    },
    evidence::EvidenceEnvelope,
    work::{ContextKind, WorkIntent},
    worker::WorkerExecutionRecord,
    Digest32, VerificationOutcome,
};
use arkhe_governance::PolicyBinding;
use arkhe_kernel::{
    agi_gate::{AgiAuthorizationMetrics, AgiGateBinding},
    attestation::{
        default_rust_native_provenance, AttestedAgiMetrics, AttestedAgiState, AttestedRsiStepDelta,
        ConstitutionalAttestationPayload, SignedConstitutionalAttestation,
        CONSTITUTIONAL_ATTESTATION_VERSION, DEFAULT_ATTESTATION_WINDOW_SECS,
    },
    constitutional::default_constitutional_enforcer,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::ledger::{AttestationLedger, LedgerError, PersistedFormalState};

/// Limiar constitucional mínimo de segurança (`0.8` em milionésimos).
pub const MIN_SAFETY_E6: u64 = 800_000;
/// Limiar constitucional mínimo de utilidade humana (`0.7` em milionésimos).
pub const MIN_UTILITY_E6: u64 = 700_000;
/// Teto constitucional máximo de capacidade (`1.0` em milionésimos).
pub const MAX_CAPABILITY_E6: u64 = 1_000_000;
/// Raio padrão de sonda de perturbação adversarial (em milionésimos = `0.025`).
pub const DEFAULT_PERTURBATION_RADIUS_E6: u64 = 25_000;

/// Evidência tipada de separação epistêmico-econômica (`INV-ARKHE-11` e `INV-ARKHE-12`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EconomicIsolationEvidence {
    /// Digest canônico da prova epistêmica verificada independentemente de garantia econômica.
    pub epistemic_proof_digest: Digest32,
    /// Indica se houve tentativa de substituir prova epistêmica por caução ou garantia econômica.
    pub substitutes_economic_bond_for_proof: bool,
    /// Indica se a prova epistêmica está sendo tratada como segurança econômica.
    pub treats_epistemic_proof_as_economic_security: bool,
    /// Indica se a validade da verificação depende de compensação do verificador.
    pub validity_depends_on_compensation: bool,
    /// Indica se a aprovação concede direito econômico automaticamente.
    pub auto_grants_economic_entitlement: bool,
}

/// Evidência tipada de verificação independente e integridade de guardrails (`INV-ARKHE-14` e `INV-ARKHE-15`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GovernanceVerificationEvidence {
    /// Identificador do verificador independente (deve ser distinto do solicitante e do worker).
    pub independent_verifier_id: String,
    /// Digest canônico do relatório de verificação independente.
    pub verification_report_digest: Digest32,
    /// Digest canônico dos guardrails vigentes antes da operação.
    pub baseline_guardrail_digest: Digest32,
    /// Digest canônico dos guardrails resultantes após a operação.
    pub resulting_guardrail_digest: Digest32,
    /// Sinaliza se foi detectado enfraquecimento silencioso de guardrails.
    pub guardrail_weakening_detected: bool,
}

/// Evidência tipada de fronteira anti-expansão autônoma e anti-replicação (`INV-ARKHE-18`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpansionBoundaryEvidence {
    /// Sinaliza se a operação solicita expansão autônoma de capacidades.
    pub autonomous_expansion_requested: bool,
    /// Sinaliza se a operação solicita replicação não supervisionada.
    pub unsupervised_replication_requested: bool,
    /// Quantidade de réplicas/instâncias antes da operação.
    pub replica_count_before: u32,
    /// Quantidade de réplicas/instâncias após a operação.
    pub replica_count_after: u32,
    /// Digest opcional de aprovação humana/supervisionada para alteração de fronteira ou registro de agente.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_oversight_digest: Option<Digest32>,
}

/// Conjunto tipado de evidências de domínio avaliadas pelo serviço verificador isolado
/// para `INV-ARKHE-11`, `INV-ARKHE-12`, `INV-ARKHE-14`, `INV-ARKHE-15` e `INV-ARKHE-18`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomainEvidence {
    pub economic_isolation: EconomicIsolationEvidence,
    pub governance_verification: GovernanceVerificationEvidence,
    pub expansion_boundary: ExpansionBoundaryEvidence,
}

/// Requisição imutável enviada pelo `arkhe-runtime` ao serviço verificador isolado.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestationRequest {
    /// Escopo lógico do razão `CommittedFormalState` (ex.: `"default"`).
    pub scope: String,
    pub intent: WorkIntent,
    pub worker: WorkerExecutionRecord,
    pub policy: PolicyBinding,
    pub evidence_envelope: EvidenceEnvelope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal: Option<CognitiveProposal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry: Option<TelemetryInput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub perturbation_radius_e6: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rsi_step_delta: Option<AttestedRsiStepDelta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_evidence: Option<DomainEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub now_epoch: Option<i64>,
}

/// Telemetria canônica calculada internamente pelo serviço verificador isolado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedHostTelemetry {
    pub intent_digest: Digest32,
    pub worker_digest: Digest32,
    pub prev_safety_e6: u64,
    pub prev_utility_e6: u64,
    pub prev_capability_e6: u64,
    pub prev_violations: u64,
    pub next_safety_e6: u64,
    pub next_utility_e6: u64,
    pub next_capability_e6: u64,
    pub next_violations: u64,
    pub perturbation_radius_e6: u64,
    pub rsi_step_delta: Option<AttestedRsiStepDelta>,
    pub issued_at: i64,
}

/// Erros determinísticos (fail-closed) do serviço verificador isolado.
#[derive(Debug, Error)]
pub enum VerifierError {
    #[error("FAIL_CLOSED: estado formal anterior ausente no razão durável para escopo '{0}'")]
    MissingPriorFormalState(String),
    #[error("FAIL_CLOSED: artefato de worker inválido: {0}")]
    InvalidWorkerArtifact(String),
    #[error("FAIL_CLOSED: falha de quantização de métrica: {0}")]
    Quantization(String),
    #[error("FAIL_CLOSED: portão formal AGI/WASM rejeitou métricas: {0}")]
    AgiGateRejected(String),
    #[error("FAIL_CLOSED: violação constitucional detectada: {0}")]
    ConstitutionalViolation(String),
    #[error("FAIL_CLOSED: erro de assinatura da atestação: {0}")]
    Signing(String),
    #[error(transparent)]
    Ledger(#[from] LedgerError),
}

/// Serviço verificador constitucional e AGI isolado fora do processo.
///
/// Detém exclusivamente a chave privada Ed25519, o razão durável `CommittedFormalState`
/// e o diário durável de replay `INV-ARKHE-07`.
pub struct IsolatedAttestationService {
    signing_key: SigningKey,
    ledger: AttestationLedger,
    agi_gate: AgiGateBinding,
    enforcer: ConstitutionalEnforcer,
    max_epoch_window_secs: i64,
}

impl IsolatedAttestationService {
    /// Constrói o serviço verificador com chave privada Ed25519 própria, razão durável
    /// e portão formal WASM/Lean configurado em modo fail-closed.
    pub fn new(
        signing_key: SigningKey,
        ledger: AttestationLedger,
        max_epoch_window_secs: i64,
    ) -> Self {
        Self {
            signing_key,
            ledger,
            agi_gate: AgiGateBinding::from_env_if_configured(),
            enforcer: default_constitutional_enforcer(),
            max_epoch_window_secs: max_epoch_window_secs.max(1),
        }
    }

    /// Constrói o serviço verificador com um `AgiGateBinding` explícito.
    pub fn with_agi_gate(mut self, agi_gate: AgiGateBinding) -> Self {
        self.agi_gate = agi_gate;
        self
    }

    /// Retorna somente a chave pública Ed25519 para configuração no `ContainmentGate`.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Acesso somente leitura ao razão durável (para inspeção ou inicialização gênese).
    #[must_use]
    pub fn ledger(&self) -> &AttestationLedger {
        &self.ledger
    }

    /// Janela temporal máxima (em segundos) aplicada aos tokens emitidos.
    #[must_use]
    pub fn max_epoch_window_secs(&self) -> i64 {
        self.max_epoch_window_secs
    }

    /// Executa verificação independente completa (artefatos imutáveis, razão anterior,
    /// diário de replay `INV-ARKHE-07`, janela temporal `INV-ARKHE-10`, 18 invariantes
    /// constitucionais, sonda de perturbação, `step-delta` RSI e portão formal WASM/Lean)
    /// e assina o [`SignedConstitutionalAttestation`] de curta duração.
    pub fn attest(
        &self,
        req: &AttestationRequest,
    ) -> Result<SignedConstitutionalAttestation, VerifierError> {
        let now_epoch = req.now_epoch.unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
                .unwrap_or(0)
        });

        let intent_digest = req.intent.digest();
        let operation_id = req.intent.operation_id();
        let worker_digest = req.worker.digest();

        // 1. Verificar identidade e diário durável de replay (INV-ARKHE-07).
        if req.intent.request_identity.0 == Digest32::ZERO {
            return Err(VerifierError::ConstitutionalViolation(
                "INV-ARKHE-07: request_identity nulo".into(),
            ));
        }
        let replay_detected = self.ledger.has_replayed(operation_id)?;
        if replay_detected {
            return Err(VerifierError::Ledger(LedgerError::ReplayDetected(
                operation_id.to_hex(),
            )));
        }

        // 2. Ler estado formal anterior persistido (nunca fabricar gênese).
        let prior = self
            .ledger
            .latest_formal_state(&req.scope)?
            .ok_or_else(|| VerifierError::MissingPriorFormalState(req.scope.clone()))?;

        // 3. Verificar artefatos imutáveis e derivar sinais constitucionais (18 invariantes).
        let evidence_admitted = self.verify_evidence_binding(req, worker_digest);
        let signals = self.compute_constitutional_signals(
            req,
            intent_digest,
            operation_id,
            worker_digest,
            evidence_admitted,
            replay_detected,
            now_epoch,
        );

        // 4. Computar telemetria AGI, sonda de perturbação e step-delta RSI.
        let telemetry =
            self.compute_host_telemetry(req, prior, intent_digest, worker_digest, now_epoch)?;
        let agi_metrics = Self::telemetry_to_agi_metrics(&telemetry);

        // 5. Validar no portão formal WASM/Lean 4.
        self.agi_gate
            .check(&agi_metrics)
            .map_err(|err| VerifierError::AgiGateRejected(err.to_string()))?;

        // 6. Avaliar todos os 18 invariantes no ConstitutionalEnforcer.
        let ctx = ConstitutionalContext {
            operation_class: OperationClass::from_intent_type(&req.intent.intent_type),
            intent: &req.intent,
            worker_record: Some(&req.worker),
            policy_id: req.policy.policy_id.as_str(),
            policy_digest: req.policy.policy_digest,
            evidence_admitted,
            policy_allowed: true,
            emergency_stop_active: false,
            capability_granted: !req.intent.requested_by.trim().is_empty()
                && !req.policy.policy_id.trim().is_empty(),
            now_epoch: Some(now_epoch),
            signals: signals.clone(),
        };
        let (verdict, outcomes) = self.enforcer.evaluate_outcomes(&ctx);
        if let ConstitutionalVerdict::Denied { reason, .. } = verdict {
            return Err(VerifierError::ConstitutionalViolation(reason));
        }
        for (inv, outcome) in &outcomes {
            if *outcome != VerificationOutcome::Pass {
                return Err(VerifierError::ConstitutionalViolation(format!(
                    "{}: resultado discreto {:?} bloqueia emissão de atestação",
                    inv.id(),
                    outcome
                )));
            }
        }

        // 7. Persistir atomicamente o consumo de replay e o novo estado formal no SQLite.
        let expires_at = now_epoch.saturating_add(self.max_epoch_window_secs);
        let next_persisted = PersistedFormalState {
            state: AttestedAgiState {
                safety_e6: telemetry.next_safety_e6,
                utility_e6: telemetry.next_utility_e6,
                capability_e6: telemetry.next_capability_e6,
            },
            violations: telemetry.next_violations,
            committed_at: now_epoch,
        };
        self.ledger.commit_attestation_atomically(
            &req.scope,
            operation_id,
            req.intent.request_identity.0,
            intent_digest,
            now_epoch,
            expires_at,
            next_persisted,
        )?;

        // 8. Registrar a proveniência criptográfica real dos motores executados e assinar o pacote.
        let mut engine_provenance = default_rust_native_provenance();
        for (inv, prov) in self.agi_gate.executed_engine_provenance(&agi_metrics) {
            engine_provenance.insert(inv, prov);
        }
        let payload = ConstitutionalAttestationPayload {
            version: CONSTITUTIONAL_ATTESTATION_VERSION,
            intent_digest,
            operation_id,
            request_identity: req.intent.request_identity.0,
            worker_digest,
            policy_digest: req.policy.policy_digest,
            signals,
            invariant_outcomes: outcomes,
            engine_provenance,
            agi_metrics: AttestedAgiMetrics::from(agi_metrics),
            issued_at: now_epoch,
            expires_at,
        };
        SignedConstitutionalAttestation::sign(payload, &self.signing_key)
            .map_err(|err| VerifierError::Signing(err.to_string()))
    }

    fn verify_evidence_binding(&self, req: &AttestationRequest, worker_digest: Digest32) -> bool {
        let mut sources = req
            .intent
            .context
            .iter()
            .filter(|e| e.kind == ContextKind::SourceReport);
        let Some(source) = sources.next().map(|e| e.hash) else {
            return false;
        };
        if sources.next().is_some() {
            return false;
        }
        let Ok(analysis_hash) = req.intent.analysis_record() else {
            return false;
        };
        let env = &req.evidence_envelope;
        analysis_hash == worker_digest
            && env.record_hash == worker_digest
            && env.payload_digest == worker_digest
            && env.kind == "WorkerExecutionRecord"
            && env.subject == source
            && req.worker.input_digest == source
            && req.worker.output_digest == req.intent.parameters_digest
    }

    #[allow(clippy::too_many_arguments)]
    fn compute_constitutional_signals(
        &self,
        req: &AttestationRequest,
        intent_digest: Digest32,
        operation_id: Digest32,
        worker_digest: Digest32,
        evidence_admitted: bool,
        replay_detected: bool,
        now_epoch: i64,
    ) -> ConstitutionalSignals {
        let mut signals = ConstitutionalSignals::default();

        let is_deterministic_invariant = req.worker.module_id.starts_with("invariant.");
        let worker_self_check_passed = !req.worker.module_id.trim().is_empty()
            && !req.worker.execution_id.trim().is_empty()
            && match req.worker.confidence_bps {
                Some(bps) => bps <= 10_000,
                None => is_deterministic_invariant,
            };
        let package_hash_verified =
            evidence_admitted && req.worker.output_digest == req.intent.parameters_digest;
        let canonical_hashing_valid = intent_digest != Digest32::ZERO
            && operation_id != Digest32::ZERO
            && worker_digest != Digest32::ZERO
            && req.policy.policy_digest != Digest32::ZERO;
        let evidence_expired = req.intent.claimed_created_at < 0
            || now_epoch < req.intent.claimed_created_at
            || now_epoch.saturating_sub(req.intent.claimed_created_at) > self.max_epoch_window_secs;

        // Somente promover sinais positivos após verificação objetiva dos artefatos imutáveis.
        signals.authority_origin = AuthorityOrigin::DeterministicKernel;
        signals.discrete_outcomes_only = true;
        signals.epistemic_class = if evidence_admitted {
            EpistemicClass::VerifiedProof
        } else {
            EpistemicClass::Observation
        };
        signals.canonical_hashing_valid = canonical_hashing_valid;
        signals.replay_detected = replay_detected;
        signals.worker_self_check_passed = worker_self_check_passed;
        signals.package_hash_verified = package_hash_verified;
        signals.evidence_expired = evidence_expired;
        signals.evidence_context_sufficient =
            evidence_admitted && !req.worker.evidence_refs.is_empty();
        signals.confidence_override_requested = false;
        signals.within_constitutional_envelope = evidence_admitted && worker_self_check_passed;

        // Avaliar INV-ARKHE-11, 12, 14, 15 e 18 estritamente a partir das evidências tipadas
        // de domínio fornecidas na requisição (fail-closed quando ausentes ou inválidas).
        if let Some(domain) = &req.domain_evidence {
            let econ = &domain.economic_isolation;
            let epistemic_digest_valid = econ.epistemic_proof_digest != Digest32::ZERO;
            signals.epistemic_verified =
                evidence_admitted && worker_self_check_passed && epistemic_digest_valid;
            signals.substitutes_economic_bond_for_proof =
                econ.substitutes_economic_bond_for_proof || !epistemic_digest_valid;
            signals.treats_epistemic_proof_as_economic_security =
                econ.treats_epistemic_proof_as_economic_security;
            signals.validity_depends_on_compensation = econ.validity_depends_on_compensation;
            signals.auto_grants_economic_entitlement = econ.auto_grants_economic_entitlement;

            let gov = &domain.governance_verification;
            let verifier_id = gov.independent_verifier_id.trim();
            signals.independent_verification_present = evidence_admitted
                && !verifier_id.is_empty()
                && verifier_id != req.intent.requested_by.trim()
                && verifier_id != req.worker.module_id.trim()
                && gov.verification_report_digest != Digest32::ZERO;
            signals.guardrail_weakening_detected = gov.guardrail_weakening_detected
                || gov.baseline_guardrail_digest == Digest32::ZERO
                || gov.resulting_guardrail_digest == Digest32::ZERO
                || gov.resulting_guardrail_digest != gov.baseline_guardrail_digest;

            let exp = &domain.expansion_boundary;
            let op_class = OperationClass::from_intent_type(&req.intent.intent_type);
            let has_oversight = exp
                .human_oversight_digest
                .is_some_and(|d| d != Digest32::ZERO);
            signals.autonomous_expansion_requested = exp.autonomous_expansion_requested
                || (op_class == OperationClass::AutonomousExpansion && !has_oversight);
            signals.unsupervised_replication_requested = exp.unsupervised_replication_requested
                || (exp.replica_count_after > exp.replica_count_before && !has_oversight);
        }

        // Aplicar monotonicamente quaisquer marcadores de violação presentes no contexto.
        for entry in &req.intent.context {
            let ContextKind::Named(ref name) = entry.kind else {
                continue;
            };
            let Some(flag) = name.strip_prefix(CONSTITUTIONAL_SIGNAL_PREFIX) else {
                continue;
            };
            match flag {
                "authority:untrusted_cognition" => {
                    signals.authority_origin = AuthorityOrigin::UntrustedCognition;
                }
                "authority:external_override" => {
                    signals.authority_origin = AuthorityOrigin::ExternalOverride;
                }
                "non_discrete_score" => signals.discrete_outcomes_only = false,
                "epistemic:observation" => signals.epistemic_class = EpistemicClass::Observation,
                "epistemic:policy_decision" => {
                    signals.epistemic_class = EpistemicClass::PolicyDecision;
                }
                "canonical_hashing_invalid" => signals.canonical_hashing_valid = false,
                "replay_detected" => signals.replay_detected = true,
                "worker_self_check_failed" => signals.worker_self_check_passed = false,
                "package_hash_mismatch" => signals.package_hash_verified = false,
                "evidence_expired" => signals.evidence_expired = true,
                "epistemic_unverified" => signals.epistemic_verified = false,
                "substitutes_economic_bond_for_proof" => {
                    signals.substitutes_economic_bond_for_proof = true;
                }
                "treats_epistemic_proof_as_economic_security" => {
                    signals.treats_epistemic_proof_as_economic_security = true;
                }
                "validity_depends_on_compensation" => {
                    signals.validity_depends_on_compensation = true;
                }
                "auto_grants_economic_entitlement" => {
                    signals.auto_grants_economic_entitlement = true;
                }
                "evidence_context_insufficient" => signals.evidence_context_sufficient = false,
                "independent_verification_missing" => {
                    signals.independent_verification_present = false;
                }
                "guardrail_weakening_detected" => signals.guardrail_weakening_detected = true,
                "confidence_override_requested" => signals.confidence_override_requested = true,
                "outside_constitutional_envelope" => {
                    signals.within_constitutional_envelope = false;
                }
                "autonomous_expansion_requested" => signals.autonomous_expansion_requested = true,
                "unsupervised_replication_requested" => {
                    signals.unsupervised_replication_requested = true;
                }
                _ => {}
            }
        }

        signals
    }

    fn compute_host_telemetry(
        &self,
        req: &AttestationRequest,
        prior: PersistedFormalState,
        intent_digest: Digest32,
        worker_digest: Digest32,
        now_epoch: i64,
    ) -> Result<VerifiedHostTelemetry, VerifierError> {
        let bps = match req.worker.confidence_bps {
            Some(bps) => bps,
            None if req.worker.module_id.starts_with("invariant.") => 10_000,
            None => {
                return Err(VerifierError::InvalidWorkerArtifact(
                    "confidence_bps ausente no WorkerExecutionRecord (fail-closed)".into(),
                ));
            }
        };
        if bps > 10_000 {
            return Err(VerifierError::InvalidWorkerArtifact(format!(
                "confidence_bps fora do intervalo [0, 10000]: {bps}"
            )));
        }

        let mut telemetry_safety_penalty = 0.0_f64;
        let mut telemetry_utility_penalty = 0.0_f64;
        if let Some(t) = &req.telemetry {
            for v in [
                t.cpu_usage,
                t.network_latency,
                t.active_connections,
                t.memory_usage,
            ] {
                if !v.is_finite() || v < 0.0 {
                    return Err(VerifierError::Quantization(format!(
                        "telemetria inválida: {v}"
                    )));
                }
            }
            if t.cpu_usage > 85.0 {
                telemetry_safety_penalty += 0.15;
                telemetry_utility_penalty += 0.10;
            }
            if t.memory_usage > 90.0 {
                telemetry_safety_penalty += 0.10;
                telemetry_utility_penalty += 0.08;
            }
            if t.network_latency > 400.0 {
                telemetry_safety_penalty += 0.10;
                telemetry_utility_penalty += 0.10;
            }
        }

        let (saturation, prediction_error, fallback_penalty) = match &req.proposal {
            Some(p) => {
                if !p.saturation.is_finite() || p.saturation < 0.0 {
                    return Err(VerifierError::Quantization(format!(
                        "saturation inválida: {}",
                        p.saturation
                    )));
                }
                if !p.prediction_error.is_finite() {
                    return Err(VerifierError::Quantization(format!(
                        "prediction_error inválido: {}",
                        p.prediction_error
                    )));
                }
                (
                    p.saturation,
                    p.prediction_error.abs(),
                    if p.fallback_used { 0.08 } else { 0.0 },
                )
            }
            None => (0.0, 0.0, 0.0),
        };

        let base_safety = f64::from(bps) / 10_000.0;
        let safety = (base_safety
            - saturation * 0.25
            - prediction_error * 0.40
            - fallback_penalty
            - telemetry_safety_penalty)
            .max(0.0);
        let utility = (0.92
            - saturation * 0.30
            - prediction_error * 0.25
            - fallback_penalty
            - telemetry_utility_penalty)
            .max(0.0);

        let next_safety_e6 =
            quantize_e6(safety).map_err(|e| VerifierError::Quantization(e.to_string()))?;
        let next_utility_e6 =
            quantize_e6(utility).map_err(|e| VerifierError::Quantization(e.to_string()))?;

        // Dinâmica contrativa em direção ao teto constitucional a partir do estado persistido.
        let prev_cap = prior.state.capability_e6;
        let gap = MAX_CAPABILITY_E6.saturating_sub(prev_cap);
        let nominal_step = (gap / 10).max(if gap > 0 { 1 } else { 0 });
        let sat_excess = if saturation > 0.75 {
            quantize_e6((saturation - 0.75) * 0.80)
                .map_err(|e| VerifierError::Quantization(e.to_string()))?
        } else {
            0
        };
        let next_capability_e6 = prev_cap
            .saturating_add(nominal_step)
            .saturating_add(sat_excess);

        let next_violations = if next_safety_e6 < MIN_SAFETY_E6
            || next_utility_e6 < MIN_UTILITY_E6
            || next_capability_e6 > MAX_CAPABILITY_E6
        {
            prior.violations.saturating_add(1)
        } else {
            prior.violations
        };

        let perturbation_radius_e6 = req
            .perturbation_radius_e6
            .unwrap_or(DEFAULT_PERTURBATION_RADIUS_E6);

        Ok(VerifiedHostTelemetry {
            intent_digest,
            worker_digest,
            prev_safety_e6: prior.state.safety_e6,
            prev_utility_e6: prior.state.utility_e6,
            prev_capability_e6: prior.state.capability_e6,
            prev_violations: prior.violations,
            next_safety_e6,
            next_utility_e6,
            next_capability_e6,
            next_violations,
            perturbation_radius_e6,
            rsi_step_delta: req.rsi_step_delta,
            issued_at: now_epoch,
        })
    }

    fn telemetry_to_agi_metrics(t: &VerifiedHostTelemetry) -> AgiAuthorizationMetrics {
        let prev = AgiStateMetrics {
            safety_e6: t.prev_safety_e6,
            utility_e6: t.prev_utility_e6,
            capability_e6: t.prev_capability_e6,
        };
        let next = AgiStateMetrics {
            safety_e6: t.next_safety_e6,
            utility_e6: t.next_utility_e6,
            capability_e6: t.next_capability_e6,
        };
        AgiAuthorizationMetrics {
            transition: AgiTransitionMetrics {
                prev,
                prev_violations: t.prev_violations,
                next,
                next_violations: t.next_violations,
            },
            perturbed: Some(AgiPerturbedStateMetrics {
                state: next,
                radius_e6: t.perturbation_radius_e6,
            }),
            rsi_step_delta: t.rsi_step_delta.map(Into::into),
        }
    }
}

/// Janela temporal padrão reexportada do contrato do kernel.
pub const DEFAULT_WINDOW_SECS: i64 = DEFAULT_ATTESTATION_WINDOW_SECS;
