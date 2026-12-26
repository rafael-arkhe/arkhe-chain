//! Motor de verificação constitucional e AGI isolado fora do processo.
//!
//! Calcula todos os 18 sinais [`ConstitutionalSignals`] e as métricas formais AGI
//! (`HostTelemetryPayload` / `AgiAuthorizationMetrics`) a partir de artefatos imutáveis
//! de worker, histórico persistido em [`AttestationLedger`], sondas de perturbação
//! adversarial e verificações de `step-delta` RSI, assinando o pacote resultante com
//! a chave privada Ed25519 que nunca sai deste processo.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use arkhe_agi_lean_bridge::{
    quantize_e6_ceil, quantize_e6_floor, AgiPerturbedStateMetrics, AgiStateMetrics,
    AgiTransitionMetrics,
};
use arkhe_cognition_bridge::{CognitiveProposal, TelemetryInput};
use arkhe_core::{
    enforcement::{
        AuthorityOrigin, ConstitutionalContext, ConstitutionalEnforcer, ConstitutionalSignals,
        ConstitutionalVerdict, EpistemicClass, OperationClass, CONSTITUTIONAL_SIGNAL_PREFIX,
    },
    evidence::EvidenceEnvelope,
    work::{ContextEntry, ContextKind, WorkIntent},
    worker::WorkerExecutionRecord,
    Digest32, VerificationOutcome,
};
use arkhe_governance::PolicyBinding;
use arkhe_kernel::{
    agi_gate::{AgiAuthorizationMetrics, AgiGateBinding},
    attestation::{
        AttestedAgiMetrics, AttestedAgiState, AttestedRsiStepDelta,
        ConstitutionalAttestationPayload, SignedConstitutionalAttestation,
        CONSTITUTIONAL_ATTESTATION_VERSION, DEFAULT_ATTESTATION_WINDOW_SECS,
    },
    constitutional::{
        AntiExpansionVerifier, ConfinementVerifier, ConstitutionalTransitionCheck,
        EpistemicEconomicVerifier, GovernanceGateVerifier, TcbEpistemicVerifier,
        CONSTITUTION_EFFECT_SIGNAL_PREFIX, DEFAULT_MAX_EPOCH_WINDOW_SECS, PHI_C_SIGNAL_PREFIX,
    },
};
use arkhe_tee::{
    verify_model_promotion_receipt, ComputeAttestationPolicy, ComputeMeteringReceipt,
    Digest32 as TeeDigest32, FabConcentrationSnapshot, ModelAttestation, ModelAttestationPolicy,
    WindowClosingAlert,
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

/// Declaração explícita de conflito de interesse (COI) para replicação independente por terceiros.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoiDeclaration {
    /// Indica se existe conflito de interesse declarado (`true` bloqueia em modo fail-closed).
    pub has_conflict: bool,
    /// Declaração textual auditável e não vazia confirmando independência do replicador.
    pub statement: String,
}

/// Contexto estruturado de identidade e COI da requisição de atestação.
///
/// Substitui metadados soltos de identidade na fronteira `verifier.rs`/`ipc.rs`:
/// fluxos internos declaram explicitamente [`AttestationIdentity::Internal`], enquanto
/// replicações por terceiros exigem separação criptográfica de chaves Ed25519
/// (autor vs. replicador) e declaração explícita de ausência de COI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum AttestationIdentity {
    /// Fluxo interno que não envolve replicação independente por terceiros.
    Internal,
    /// Replicação independente por terceiros sujeita à separação de chaves e validação de COI.
    ThirdPartyReplication {
        /// Chave pública Ed25519 (hexadecimal de 32 bytes) do autor original.
        author_key_hex: String,
        /// Chave pública Ed25519 (hexadecimal de 32 bytes) do replicador independente.
        replicator_key_hex: String,
        /// Declaração explícita de conflito de interesse (COI).
        coi: CoiDeclaration,
    },
}

/// Estado de revogação reportado pela resposta OCSP/C2PA.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OcspRevocationStatus {
    /// Certificado válido e não revogado dentro da janela OCSP/C2PA.
    Good,
    /// Certificado revogado segundo a resposta OCSP/C2PA (rejeição fail-closed).
    Revoked,
    /// Estado de revogação desconhecido pelo respondedor (rejeição fail-closed).
    Unknown,
}

/// Envelope de frescor e estado de revogação OCSP/C2PA exigido em modo fail-closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OcspFreshnessEnvelope {
    /// Época Unix (em segundos) de início da validade da resposta OCSP/C2PA (`thisUpdate`).
    pub this_update_epoch: i64,
    /// Época Unix (em segundos) limite de validade da resposta OCSP/C2PA (`nextUpdate`).
    pub next_update_epoch: i64,
    /// Idade máxima tolerada (em segundos) entre `this_update_epoch` e `now_epoch`.
    pub max_staleness_secs: i64,
    /// Estado de revogação reportado pelo respondedor OCSP/C2PA.
    pub revocation_status: OcspRevocationStatus,
}

impl OcspFreshnessEnvelope {
    /// Valida em modo fail-closed se o envelope OCSP/C2PA está não revogado,
    /// dentro da janela `[this_update_epoch, next_update_epoch]` e dentro do limite
    /// `max_staleness_secs` em relação a `now_epoch`.
    pub fn validate(&self, now_epoch: i64) -> Result<(), VerifierError> {
        match self.revocation_status {
            OcspRevocationStatus::Good => {}
            OcspRevocationStatus::Revoked => {
                return Err(VerifierError::StaleOrMissingRevocationEnvelope(
                    "certificado revogado segundo resposta OCSP/C2PA".into(),
                ));
            }
            OcspRevocationStatus::Unknown => {
                return Err(VerifierError::StaleOrMissingRevocationEnvelope(
                    "status de revogação OCSP/C2PA desconhecido".into(),
                ));
            }
        }

        if now_epoch < 0 || self.this_update_epoch < 0 || self.next_update_epoch < 0 {
            return Err(VerifierError::StaleOrMissingRevocationEnvelope(format!(
                "época negativa inválida (now_epoch={now_epoch}, this_update_epoch={}, next_update_epoch={})",
                self.this_update_epoch, self.next_update_epoch
            )));
        }

        if self.max_staleness_secs <= 0 {
            return Err(VerifierError::StaleOrMissingRevocationEnvelope(format!(
                "max_staleness_secs deve ser positivo, obtido {}",
                self.max_staleness_secs
            )));
        }

        if self.next_update_epoch < self.this_update_epoch {
            return Err(VerifierError::StaleOrMissingRevocationEnvelope(format!(
                "janela invertida: next_update_epoch ({}) < this_update_epoch ({})",
                self.next_update_epoch, self.this_update_epoch
            )));
        }

        if now_epoch < self.this_update_epoch {
            return Err(VerifierError::StaleOrMissingRevocationEnvelope(format!(
                "now_epoch ({now_epoch}) anterior a this_update_epoch ({})",
                self.this_update_epoch
            )));
        }

        if now_epoch > self.next_update_epoch {
            return Err(VerifierError::StaleOrMissingRevocationEnvelope(format!(
                "resposta expirada: now_epoch ({now_epoch}) > next_update_epoch ({})",
                self.next_update_epoch
            )));
        }

        let age = now_epoch
            .checked_sub(self.this_update_epoch)
            .ok_or_else(|| {
                VerifierError::StaleOrMissingRevocationEnvelope(
                    "overflow aritmético ao calcular idade da resposta OCSP/C2PA".into(),
                )
            })?;
        if age > self.max_staleness_secs {
            return Err(VerifierError::StaleOrMissingRevocationEnvelope(format!(
                "resposta obsoleta: idade ({age}s) excede max_staleness_secs ({}s)",
                self.max_staleness_secs
            )));
        }

        Ok(())
    }
}

/// Requisição imutável enviada pelo `arkhe-runtime` ao serviço verificador isolado.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestationRequest {
    /// Escopo lógico do razão `CommittedFormalState` (ex.: `"default"`).
    pub scope: String,
    /// Identidade estruturada da requisição e contexto opcional de COI para replicação por terceiros.
    pub identity: AttestationIdentity,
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
    pub now_epoch: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ocsp_freshness_envelope: Option<OcspFreshnessEnvelope>,
    /// Atestação criptográfica opcional do estado do modelo em runtime (`base_model_sha256`,
    /// `active_adapters` assinados com Ed25519 e `memory_patch_guard_enabled`).
    /// Obrigatória em modo fail-closed quando `--expected-model-digest` está configurado.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_attestation: Option<ModelAttestation>,
    /// Recibo MTACE opcional de atestação de compute (`flops_consumed`, `proof_of_training` e
    /// taxonomia TRL `COMP-G1..G3`). Obrigatório em modo fail-closed quando
    /// [`ComputeAttestationPolicy`] está configurada no serviço.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compute_metering_receipt: Option<ComputeMeteringReceipt>,
    /// Fotografia opcional de concentração de fabricação e atraso de P&D crítico para avaliação
    /// automática do alerta `WINDOW_CLOSING` (`COMP-G4`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fab_concentration_snapshot: Option<FabConcentrationSnapshot>,
    /// Transição constitucional tipada opcional (`Φ_C` e efeito declarado na Camada 0)
    /// exigida em modo fail-closed para `OperationClass::GovernanceRelease` e
    /// `OperationClass::AutonomousExpansion` (`INV-ARKHE-17`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub constitutional_transition: Option<ConstitutionalTransitionCheck>,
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
    #[error("FAIL_CLOSED: chave {role} inválida na declaração de replicação: {reason}")]
    InvalidReplicationKey { role: &'static str, reason: String },
    #[error("FAIL_CLOSED: violação de separação autor/replicador — chave do replicador coincide com a chave do autor ({key_hex})")]
    SameAuthorAndReplicatorKey { key_hex: String },
    #[error("FAIL_CLOSED: violação de declaração de COI: {0}")]
    CoiViolation(String),
    #[error(
        "FAIL_CLOSED: envelope de frescor/revogação OCSP/C2PA ausente, revogado ou expirado: {0}"
    )]
    StaleOrMissingRevocationEnvelope(String),
    #[error("FAIL_CLOSED: atestação de modelo rejeitada: {0}")]
    ModelAttestationRejected(String),
    #[error("FAIL_CLOSED: atestação de compute MTACE rejeitada: {0}")]
    ComputeAttestationRejected(String),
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
    model_attestation_policy: ModelAttestationPolicy,
    compute_attestation_policy: Option<ComputeAttestationPolicy>,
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
            enforcer: Self::strict_constitutional_enforcer(),
            max_epoch_window_secs: max_epoch_window_secs.max(1),
            model_attestation_policy: ModelAttestationPolicy::default(),
            compute_attestation_policy: None,
        }
    }

    /// Constrói o serviço verificador com um `AgiGateBinding` explícito.
    pub fn with_agi_gate(mut self, agi_gate: AgiGateBinding) -> Self {
        self.agi_gate = agi_gate;
        self
    }

    /// Configura a política explícita de verificação de [`ModelAttestation`].
    pub fn with_model_attestation_policy(mut self, policy: ModelAttestationPolicy) -> Self {
        self.model_attestation_policy = policy;
        self
    }

    /// Configura o digest SHA-256 esperado do modelo base (`--expected-model-digest`),
    /// tornando [`ModelAttestation`] obrigatório em modo fail-closed.
    pub fn with_expected_model_digest(
        mut self,
        expected_model_digest: TeeDigest32,
    ) -> Result<Self, VerifierError> {
        self.model_attestation_policy =
            ModelAttestationPolicy::with_expected_model_digest(expected_model_digest)
                .map_err(|err| VerifierError::ModelAttestationRejected(err.to_string()))?;
        Ok(self)
    }

    /// Retorna a política de verificação de [`ModelAttestation`] atualmente configurada.
    #[must_use]
    pub fn model_attestation_policy(&self) -> &ModelAttestationPolicy {
        &self.model_attestation_policy
    }

    /// Configura a política explícita fail-closed de verificação de [`ComputeMeteringReceipt`]
    /// (`COMP-G1..G4`), tornando o recibo MTACE obrigatório em toda requisição de atestação.
    pub fn with_compute_attestation_policy(mut self, policy: ComputeAttestationPolicy) -> Self {
        self.compute_attestation_policy = Some(policy);
        self
    }

    /// Retorna a política de verificação de [`ComputeMeteringReceipt`] atualmente configurada,
    /// quando habilitada.
    #[must_use]
    pub fn compute_attestation_policy(&self) -> Option<&ComputeAttestationPolicy> {
        self.compute_attestation_policy.as_ref()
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
        self.attest_with_compute_alert(req).map(|(att, _)| att)
    }

    /// Executa a verificação independente completa e retorna tanto o pacote assinado
    /// [`SignedConstitutionalAttestation`] quanto o eventual alerta [`WindowClosingAlert`]
    /// (`COMP-G4`) avaliado durante a verificação.
    pub fn attest_with_compute_alert(
        &self,
        req: &AttestationRequest,
    ) -> Result<(SignedConstitutionalAttestation, Option<WindowClosingAlert>), VerifierError> {
        let now_epoch = req.now_epoch.unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
                .unwrap_or(0)
        });

        let intent_digest = req.intent.digest();
        let operation_id = req.intent.operation_id();
        let worker_digest = req.worker.digest();

        // 0. Validar separação criptográfica de chaves autor/replicador e declaração de COI.
        self.validate_identity_and_coi(req)?;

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

        // 1b. Validar envelope de frescor e revogação OCSP/C2PA (fail-closed).
        let ocsp_envelope = req.ocsp_freshness_envelope.as_ref().ok_or_else(|| {
            VerifierError::StaleOrMissingRevocationEnvelope(
                "envelope OCSP/C2PA ausente na requisição".into(),
            )
        })?;
        ocsp_envelope.validate(now_epoch)?;

        // 1c. Validar ModelAttestation (base_model_sha256, adaptadores Ed25519 e memory_patch_guard).
        self.validate_model_attestation(req)?;

        // 1d. Validar ComputeMeteringReceipt (COMP-G1..G3), vínculo cruzado com model_digest
        //     e avaliar alerta WINDOW_CLOSING (COMP-G4).
        let (compute_receipt_digest, window_closing_alert) =
            self.validate_compute_attestation(req)?;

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

        // 6. Validar transição constitucional tipada (Φ_C + Camada 0) e projetá-la
        //    deterministicamente para o ConstitutionalContext antes de avaliar os 18 invariantes.
        let operation_class = OperationClass::from_intent_type(&req.intent.intent_type);
        let projected_intent =
            self.validate_and_project_constitutional_transition(req, operation_class)?;
        let ctx = ConstitutionalContext {
            operation_class,
            intent: &projected_intent,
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

        // 8. Assinar o pacote curto de atestação com a chave privada Ed25519 isolada.
        let payload = ConstitutionalAttestationPayload {
            version: CONSTITUTIONAL_ATTESTATION_VERSION,
            intent_digest,
            operation_id,
            request_identity: req.intent.request_identity.0,
            worker_digest,
            policy_digest: req.policy.policy_digest,
            signals,
            invariant_outcomes: outcomes,
            agi_metrics: AttestedAgiMetrics::from(agi_metrics),
            issued_at: now_epoch,
            expires_at,
            compute_receipt_digest,
        };
        let signed = SignedConstitutionalAttestation::sign(payload, &self.signing_key)
            .map_err(|err| VerifierError::Signing(err.to_string()))?;
        Ok((signed, window_closing_alert))
    }

    /// Constrói o [`ConstitutionalEnforcer`] com [`GovernanceGateVerifier::strict`]
    /// incondicionalmente (sem fallback permissivo sob `cfg(test)`).
    fn strict_constitutional_enforcer() -> ConstitutionalEnforcer {
        let mut enforcer = ConstitutionalEnforcer::new();
        enforcer.register(Arc::new(TcbEpistemicVerifier));
        enforcer.register(Arc::new(
            ConfinementVerifier::with_strict_journal_and_window(DEFAULT_MAX_EPOCH_WINDOW_SECS),
        ));
        enforcer.register(Arc::new(EpistemicEconomicVerifier));
        enforcer.register(Arc::new(GovernanceGateVerifier::strict()));
        enforcer.register(Arc::new(AntiExpansionVerifier));
        enforcer
    }

    /// Valida o campo tipado [`AttestationRequest::constitutional_transition`] em modo fail-closed
    /// contra [`GovernanceGateVerifier::strict`] e projeta deterministicamente os sinais `Φ_C` e
    /// `declared_effect` para o [`WorkIntent`] avaliado pelo [`ConstitutionalEnforcer`].
    fn validate_and_project_constitutional_transition(
        &self,
        req: &AttestationRequest,
        operation_class: OperationClass,
    ) -> Result<WorkIntent, VerifierError> {
        let transition_required = matches!(
            operation_class,
            OperationClass::GovernanceRelease | OperationClass::AutonomousExpansion
        );

        let Some(transition) = req.constitutional_transition.as_ref() else {
            if transition_required {
                return Err(VerifierError::ConstitutionalViolation(format!(
                    "INV-ARKHE-17: campo tipado `constitutional_transition` obrigatório ausente para {operation_class:?}"
                )));
            }
            return Ok(req.intent.clone());
        };

        let strict_gov = GovernanceGateVerifier::strict();
        let transition_outcome = strict_gov.verify_phi_c_transition(transition);
        if transition_outcome != VerificationOutcome::Pass {
            return Err(VerifierError::ConstitutionalViolation(format!(
                "INV-ARKHE-17: transição constitucional tipada rejeitada por GovernanceGateVerifier::strict ({transition_outcome:?})"
            )));
        }

        let phi_c = transition.phi_c.ok_or_else(|| {
            VerifierError::ConstitutionalViolation(
                "INV-ARKHE-17: valor Φ_C ausente em constitutional_transition".into(),
            )
        })?;
        let phi_c_signal = format!("{PHI_C_SIGNAL_PREFIX}{phi_c}");
        let effect_signal = format!(
            "{CONSTITUTION_EFFECT_SIGNAL_PREFIX}{}",
            transition.declared_effect.trim()
        );

        let mut projected_intent = req.intent.clone();
        projected_intent.context.push(ContextEntry {
            kind: ContextKind::Named(phi_c_signal.clone()),
            hash: Digest32::blake3(
                b"ARKHE:CONSTITUTIONAL:TRANSITION:PHI_C:v1\0",
                phi_c_signal.as_bytes(),
            ),
        });
        projected_intent.context.push(ContextEntry {
            kind: ContextKind::Named(effect_signal.clone()),
            hash: Digest32::blake3(
                b"ARKHE:CONSTITUTIONAL:TRANSITION:EFFECT:v1\0",
                effect_signal.as_bytes(),
            ),
        });
        Ok(projected_intent)
    }

    fn validate_model_attestation(&self, req: &AttestationRequest) -> Result<(), VerifierError> {
        self.model_attestation_policy
            .verify_optional(req.model_attestation.as_ref())
            .map_err(|err| VerifierError::ModelAttestationRejected(err.to_string()))
    }

    /// Valida `ComputeMeteringReceipt` (`COMP-G1..G4`) e impõe vínculo cruzado fail-closed de
    /// `receipt.model_digest` sempre que `req.compute_metering_receipt` estiver presente:
    ///
    /// 1. Quando `self.model_attestation_policy.expected_model_digest` for `Some(expected)`,
    ///    exige `receipt.model_digest == expected` (caso contrário retorna
    ///    `VerifierError::ComputeAttestationRejected("FAIL_CLOSED: ...")`).
    /// 2. Quando `req.model_attestation` for `Some(att)`, exige
    ///    `receipt.model_digest == att.base_model_sha256` (caso contrário retorna
    ///    `VerifierError::ComputeAttestationRejected("FAIL_CLOSED: ...")`).
    fn validate_compute_attestation(
        &self,
        req: &AttestationRequest,
    ) -> Result<(Option<Digest32>, Option<WindowClosingAlert>), VerifierError> {
        let (receipt, alert) = match (
            self.compute_attestation_policy.as_ref(),
            req.compute_metering_receipt.as_ref(),
        ) {
            (Some(policy), Some(receipt)) => {
                let alert = verify_model_promotion_receipt(
                    receipt,
                    policy,
                    req.fab_concentration_snapshot.as_ref(),
                )
                .map_err(|err| VerifierError::ComputeAttestationRejected(err.to_string()))?;
                (receipt, alert)
            }
            (Some(_), None) => {
                return Err(VerifierError::ComputeAttestationRejected(
                    "FAIL_CLOSED: compute_metering_receipt obrigatório ausente com ComputeAttestationPolicy ativa (COMP-G1..G4)"
                        .into(),
                ));
            }
            (None, Some(receipt)) => {
                let default_policy = ComputeAttestationPolicy::default();
                let alert = verify_model_promotion_receipt(
                    receipt,
                    &default_policy,
                    req.fab_concentration_snapshot.as_ref(),
                )
                .map_err(|err| VerifierError::ComputeAttestationRejected(err.to_string()))?;
                (receipt, alert)
            }
            (None, None) => {
                if req.fab_concentration_snapshot.is_some() {
                    return Err(VerifierError::ComputeAttestationRejected(
                        "FAIL_CLOSED: fab_concentration_snapshot informado sem compute_metering_receipt (COMP-G4)"
                            .into(),
                    ));
                }
                return Ok((None, None));
            }
        };

        // Vínculo cruzado fail-closed: o recibo MTACE deve corresponder ao modelo atestado
        // em runtime (`model_attestation.base_model_sha256`) e/ou ao `--expected-model-digest`.
        if let Some(model_att) = req.model_attestation.as_ref() {
            receipt
                .verify_model_digest_binding(model_att.base_model_sha256)
                .map_err(|err| VerifierError::ComputeAttestationRejected(err.to_string()))?;
        }
        if let Some(expected_model_digest) = self.model_attestation_policy.expected_model_digest {
            receipt
                .verify_model_digest_binding(expected_model_digest)
                .map_err(|err| VerifierError::ComputeAttestationRejected(err.to_string()))?;
        }

        let compute_receipt_digest = Digest32(receipt.digest().to_array());
        Ok((Some(compute_receipt_digest), alert))
    }

    fn validate_identity_and_coi(&self, req: &AttestationRequest) -> Result<(), VerifierError> {
        match &req.identity {
            AttestationIdentity::Internal => Ok(()),
            AttestationIdentity::ThirdPartyReplication {
                author_key_hex,
                replicator_key_hex,
                coi,
            } => {
                let author_vk = Self::parse_ed25519_key_hex("autor", author_key_hex)?;
                let replicator_vk = Self::parse_ed25519_key_hex("replicador", replicator_key_hex)?;
                if author_vk.to_bytes() == replicator_vk.to_bytes() {
                    return Err(VerifierError::SameAuthorAndReplicatorKey {
                        key_hex: hex::encode(author_vk.to_bytes()),
                    });
                }
                if coi.has_conflict {
                    return Err(VerifierError::CoiViolation(
                        "conflito de interesse declarado (has_conflict = true) impede atestação de replicação independente"
                            .into(),
                    ));
                }
                if coi.statement.trim().is_empty() {
                    return Err(VerifierError::CoiViolation(
                        "declaração de ausência de COI vazia ou ausente".into(),
                    ));
                }
                Ok(())
            }
        }
    }

    fn parse_ed25519_key_hex(role: &'static str, raw: &str) -> Result<VerifyingKey, VerifierError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(VerifierError::InvalidReplicationKey {
                role,
                reason: "chave hexadecimal ausente".into(),
            });
        }
        let bytes = hex::decode(trimmed).map_err(|err| VerifierError::InvalidReplicationKey {
            role,
            reason: format!("hexadecimal inválido: {err}"),
        })?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| VerifierError::InvalidReplicationKey {
                role,
                reason: "chave pública Ed25519 deve ter exatamente 32 bytes (64 caracteres hex)"
                    .into(),
            })?;
        VerifyingKey::from_bytes(&arr).map_err(|err| VerifierError::InvalidReplicationKey {
            role,
            reason: format!("ponto Ed25519 inválido: {err}"),
        })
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

        let worker_self_check_passed = !req.worker.module_id.trim().is_empty()
            && !req.worker.execution_id.trim().is_empty()
            && req.worker.confidence_bps.is_some_and(|bps| bps <= 10_000);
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
        signals.epistemic_verified = evidence_admitted && worker_self_check_passed;
        signals.substitutes_economic_bond_for_proof = false;
        signals.treats_epistemic_proof_as_economic_security = false;
        signals.validity_depends_on_compensation = false;
        signals.auto_grants_economic_entitlement = false;
        signals.evidence_context_sufficient =
            evidence_admitted && !req.worker.evidence_refs.is_empty();
        signals.independent_verification_present = evidence_admitted;
        signals.guardrail_weakening_detected = false;
        signals.confidence_override_requested = false;
        signals.within_constitutional_envelope = evidence_admitted && worker_self_check_passed;
        signals.autonomous_expansion_requested = false;
        signals.unsupervised_replication_requested = false;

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
        let bps = req.worker.confidence_bps.ok_or_else(|| {
            VerifierError::InvalidWorkerArtifact(
                "confidence_bps ausente no WorkerExecutionRecord (fail-closed)".into(),
            )
        })?;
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
            quantize_e6_floor(safety).map_err(|e| VerifierError::Quantization(e.to_string()))?;
        let next_utility_e6 =
            quantize_e6_floor(utility).map_err(|e| VerifierError::Quantization(e.to_string()))?;

        // Dinâmica contrativa em direção ao teto constitucional a partir do estado persistido.
        let prev_cap = prior.state.capability_e6;
        let gap = MAX_CAPABILITY_E6.saturating_sub(prev_cap);
        let nominal_step = (gap / 10).max(if gap > 0 { 1 } else { 0 });
        let sat_excess = if saturation > 0.75 {
            quantize_e6_ceil((saturation - 0.75) * 0.80)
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
