//! Contrato canônico de envelope constitucional e AGI assinado com Ed25519 em `arkhe-kernel`.
//!
//! Vincula criptograficamente, sob uma única assinatura Ed25519 com separação de domínio:
//! - o resumo da intenção (`intent.digest()`), a identidade da requisição (`RequestIdentity` /
//!   `operation_id`), o resumo do artefato de worker (`worker.digest()`), `policy_digest` e
//!   `checkpoint_digest`;
//! - as evidências tipadas de domínio ([`ConstitutionalDomainEvidence`]);
//! - os sinais constitucionais verificados ([`ConstitutionalSignals`]);
//! - o mapa completo de resultados dos 18 invariantes (`INV-ARKHE-01`..`INV-ARKHE-18`);
//! - as métricas formais obrigatórias de transição, perturbação adversarial e `step-delta` RSI
//!   ([`AttestedAgiMetrics`]);
//! - a janela temporal estrita (`issued_at` / `expires_at`, `INV-ARKHE-10`).

use std::collections::BTreeMap;

use arkhe_agi_lean_bridge::{
    AgiPerturbedStateMetrics, AgiRsiStepDeltaMetrics, AgiStateMetrics, AgiTransitionMetrics,
};
use arkhe_core::{
    canonical::encode_value,
    enforcement::{ConstitutionalSignals, OperationClass},
    invariants::{ArkheInvariant, VerificationOutcome},
    work::WorkIntent,
    worker::WorkerExecutionRecord,
    Digest32,
};
use arkhe_governance::PolicyBinding;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::agi_gate::AgiAuthorizationMetrics;
use crate::domain_evidence::ConstitutionalDomainEvidence;

/// Domínio canônico de separação da assinatura Ed25519 do envelope constitucional unificado.
pub const CONSTITUTIONAL_ENVELOPE_DOMAIN: &[u8] = b"AKG:KERNEL:CONSTITUTIONAL-ENVELOPE:v1\0";

/// Alias compatível para o domínio canônico de separação da assinatura Ed25519.
pub const CONSTITUTIONAL_ATTESTATION_DOMAIN: &[u8] = CONSTITUTIONAL_ENVELOPE_DOMAIN;

/// Versão canônica do payload do envelope constitucional unificado.
pub const CONSTITUTIONAL_ENVELOPE_VERSION: u16 = 1;

/// Alias compatível para a versão canônica do payload de atestação.
pub const CONSTITUTIONAL_ATTESTATION_VERSION: u16 = CONSTITUTIONAL_ENVELOPE_VERSION;

/// Janela temporal máxima padrão (em segundos) para validade de envelopes constitucionais.
pub const DEFAULT_ATTESTATION_WINDOW_SECS: i64 = 300;

/// Estado AGI quantizado em ponto fixo (milionésimos, `1e6`) serializável no envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestedAgiState {
    pub safety_e6: u64,
    pub utility_e6: u64,
    pub capability_e6: u64,
}

impl From<AgiStateMetrics> for AttestedAgiState {
    fn from(s: AgiStateMetrics) -> Self {
        Self {
            safety_e6: s.safety_e6,
            utility_e6: s.utility_e6,
            capability_e6: s.capability_e6,
        }
    }
}

impl From<AttestedAgiState> for AgiStateMetrics {
    fn from(s: AttestedAgiState) -> Self {
        Self {
            safety_e6: s.safety_e6,
            utility_e6: s.utility_e6,
            capability_e6: s.capability_e6,
        }
    }
}

/// Métricas obrigatórias de perturbação adversarial atestadas pelo serviço verificador isolado.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestedPerturbedState {
    pub state: AttestedAgiState,
    pub radius_e6: u64,
}

impl From<AgiPerturbedStateMetrics> for AttestedPerturbedState {
    fn from(p: AgiPerturbedStateMetrics) -> Self {
        Self {
            state: p.state.into(),
            radius_e6: p.radius_e6,
        }
    }
}

impl From<AttestedPerturbedState> for AgiPerturbedStateMetrics {
    fn from(p: AttestedPerturbedState) -> Self {
        Self {
            state: p.state.into(),
            radius_e6: p.radius_e6,
        }
    }
}

/// Métricas obrigatórias de `step-delta` RSI atestadas pelo serviço verificador isolado.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestedRsiStepDelta {
    pub weight_norm_e6: u64,
    pub loss_before_e6: u64,
    pub loss_after_e6: u64,
    pub entropy_e6: u64,
    pub min_entropy_e6: u64,
    pub max_entropy_e6: u64,
    pub max_loss_delta_e6: u64,
}

impl From<AgiRsiStepDeltaMetrics> for AttestedRsiStepDelta {
    fn from(r: AgiRsiStepDeltaMetrics) -> Self {
        let ceiling = arkhe_agi_lean_bridge::LeanPolicyCeiling::default();
        Self {
            weight_norm_e6: r.weight_norm_e6,
            loss_before_e6: r.loss_before_e6,
            loss_after_e6: r.loss_after_e6,
            entropy_e6: r.entropy_e6,
            min_entropy_e6: ceiling.min_entropy_e6,
            max_entropy_e6: ceiling.max_entropy_e6,
            max_loss_delta_e6: ceiling.max_loss_delta_e6,
        }
    }
}

impl From<AttestedRsiStepDelta> for AgiRsiStepDeltaMetrics {
    fn from(r: AttestedRsiStepDelta) -> Self {
        Self {
            weight_norm_e6: r.weight_norm_e6,
            loss_before_e6: r.loss_before_e6,
            loss_after_e6: r.loss_after_e6,
            entropy_e6: r.entropy_e6,
        }
    }
}

/// Conjunto completo e obrigatório de métricas AGI atestadas pelo verificador isolado.
///
/// Tanto `perturbed` quanto `rsi_step_delta` são obrigatórios no envelope canônico para
/// impedir qualquer omissão silenciosa de verificações formais em `INV-ARKHE-14` e `INV-ARKHE-17`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestedAgiMetrics {
    pub prev: AttestedAgiState,
    pub prev_violations: u64,
    pub next: AttestedAgiState,
    pub next_violations: u64,
    pub perturbed: AttestedPerturbedState,
    pub rsi_step_delta: AttestedRsiStepDelta,
}

impl AttestedAgiMetrics {
    /// Converte as métricas atestadas em [`AgiAuthorizationMetrics`] para o portão formal.
    #[must_use]
    pub fn to_authorization_metrics(self) -> AgiAuthorizationMetrics {
        AgiAuthorizationMetrics {
            transition: AgiTransitionMetrics {
                prev: self.prev.into(),
                prev_violations: self.prev_violations,
                next: self.next.into(),
                next_violations: self.next_violations,
            },
            perturbed: Some(self.perturbed.into()),
            rsi_step_delta: Some(self.rsi_step_delta.into()),
        }
    }
}

impl TryFrom<AgiAuthorizationMetrics> for AttestedAgiMetrics {
    type Error = AttestationError;

    fn try_from(m: AgiAuthorizationMetrics) -> Result<Self, Self::Error> {
        let perturbed = m.perturbed.ok_or_else(|| {
            AttestationError::MissingFormalMetrics(
                "métrica obrigatória `perturbed` ausente em AgiAuthorizationMetrics".into(),
            )
        })?;
        let rsi_step_delta = m.rsi_step_delta.ok_or_else(|| {
            AttestationError::MissingFormalMetrics(
                "métrica obrigatória `rsi_step_delta` ausente em AgiAuthorizationMetrics".into(),
            )
        })?;
        Ok(Self {
            prev: m.transition.prev.into(),
            prev_violations: m.transition.prev_violations,
            next: m.transition.next.into(),
            next_violations: m.transition.next_violations,
            perturbed: perturbed.into(),
            rsi_step_delta: rsi_step_delta.into(),
        })
    }
}

/// Carga canônica do envelope constitucional assinada pelo serviço verificador isolado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConstitutionalEnvelopePayload {
    pub version: u16,
    pub intent_digest: Digest32,
    pub operation_id: Digest32,
    pub request_identity: Digest32,
    pub worker_digest: Digest32,
    pub policy_digest: Digest32,
    pub checkpoint_digest: Digest32,
    pub signals: ConstitutionalSignals,
    pub domain_evidence: ConstitutionalDomainEvidence,
    pub invariant_outcomes: BTreeMap<ArkheInvariant, VerificationOutcome>,
    pub agi_metrics: AttestedAgiMetrics,
    pub issued_at: i64,
    pub expires_at: i64,
}

impl ConstitutionalEnvelopePayload {
    /// Serialização canônica usada na assinatura Ed25519 com separação de domínio.
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>, AttestationError> {
        let value = serde_json::to_value(self)
            .map_err(|err| AttestationError::Serialization(err.to_string()))?;
        let mut msg = Vec::from(CONSTITUTIONAL_ENVELOPE_DOMAIN);
        msg.extend_from_slice(&encode_value(&value));
        Ok(msg)
    }
}

/// Erros determinísticos (fail-closed) na verificação do envelope constitucional assinado.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AttestationError {
    #[error("FAIL_CLOSED: versão de envelope constitucional inválida: {0}")]
    InvalidVersion(u16),
    #[error("FAIL_CLOSED: assinatura Ed25519 do envelope constitucional inválida: {0}")]
    InvalidSignature(String),
    #[error("FAIL_CLOSED: vínculo criptográfico do envelope constitucional divergente: {0}")]
    BindingMismatch(String),
    #[error("FAIL_CLOSED: INV-ARKHE-07 identidade de requisição nula ou inválida no envelope")]
    ZeroIdentity,
    #[error("FAIL_CLOSED: INV-ARKHE-10 envelope expirado ou fora da janela temporal: {0}")]
    ExpiredOrOutsideWindow(String),
    #[error("FAIL_CLOSED: evidência de domínio constitucional inválida ou ausente: {0}")]
    InvalidDomainEvidence(String),
    #[error("FAIL_CLOSED: métricas formais obrigatórias ausentes no envelope: {0}")]
    MissingFormalMetrics(String),
    #[error(
        "FAIL_CLOSED: invariante {} sem aprovação no envelope ({outcome:?})",
        invariant.id()
    )]
    InvariantNotPassed {
        invariant: ArkheInvariant,
        outcome: VerificationOutcome,
    },
    #[error("FAIL_CLOSED: erro de serialização do envelope constitucional: {0}")]
    Serialization(String),
}

/// Envelope constitucional e AGI canônico assinado com Ed25519 pelo verificador isolado.
///
/// Consolida evidências de domínio ([`ConstitutionalDomainEvidence`]), métricas formais
/// obrigatórias ([`AttestedAgiMetrics`]) e sinais constitucionais ([`ConstitutionalSignals`])
/// sob uma única assinatura Ed25519 verificada fail-closed em todos os portões.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedConstitutionalEnvelope {
    pub payload: ConstitutionalEnvelopePayload,
    /// Assinatura Ed25519 (64 bytes em hexadecimal) sobre `canonical_signing_bytes()`.
    pub signature_hex: String,
}

impl SignedConstitutionalEnvelope {
    /// Assina o payload canônico usando a chave privada Ed25519 do verificador isolado.
    pub fn sign(
        payload: ConstitutionalEnvelopePayload,
        signing_key: &SigningKey,
    ) -> Result<Self, AttestationError> {
        let msg = payload.canonical_signing_bytes()?;
        let signature = signing_key.sign(&msg);
        Ok(Self {
            payload,
            signature_hex: hex::encode(signature.to_bytes()),
        })
    }

    /// Verifica estritamente a assinatura Ed25519, todos os vínculos criptográficos
    /// (`intent.digest()`, `policy_digest`, `worker_digest`, `checkpoint_digest`),
    /// a janela temporal (`INV-ARKHE-10`), a identidade única (`INV-ARKHE-07`),
    /// a validade das evidências tipadas de domínio para a `OperationClass` e o
    /// veredito `Pass` para todos os 18 invariantes constitucionais.
    pub fn verify(
        &self,
        verifying_key: &VerifyingKey,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        now_epoch: i64,
        max_window_secs: i64,
    ) -> Result<AgiAuthorizationMetrics, AttestationError> {
        // 1. Verificar assinatura Ed25519 antes de confiar em qualquer campo do payload.
        let sig_bytes = hex::decode(self.signature_hex.trim()).map_err(|_| {
            AttestationError::InvalidSignature("signature_hex inválido (hex esperado)".into())
        })?;
        let sig_array: [u8; 64] = sig_bytes.try_into().map_err(|_| {
            AttestationError::InvalidSignature("assinatura Ed25519 deve ter 64 bytes".into())
        })?;
        let signature = Signature::from_bytes(&sig_array);
        let msg = self.payload.canonical_signing_bytes()?;
        verifying_key.verify(&msg, &signature).map_err(|_| {
            AttestationError::InvalidSignature(
                "assinatura Ed25519 rejeitada para o payload do envelope constitucional".into(),
            )
        })?;

        // 2. Validar versão e vínculos criptográficos.
        if self.payload.version != CONSTITUTIONAL_ENVELOPE_VERSION {
            return Err(AttestationError::InvalidVersion(self.payload.version));
        }
        if self.payload.intent_digest == Digest32::ZERO
            || self.payload.intent_digest != intent.digest()
        {
            return Err(AttestationError::BindingMismatch(
                "intent_digest diverge da WorkIntent".into(),
            ));
        }
        if self.payload.operation_id == Digest32::ZERO
            || self.payload.operation_id != intent.operation_id()
        {
            return Err(AttestationError::BindingMismatch(
                "operation_id diverge da WorkIntent".into(),
            ));
        }
        if self.payload.request_identity == Digest32::ZERO
            || intent.request_identity.0 == Digest32::ZERO
            || self.payload.request_identity != intent.request_identity.0
        {
            return Err(AttestationError::ZeroIdentity);
        }
        if self.payload.worker_digest == Digest32::ZERO
            || self.payload.worker_digest != worker.digest()
        {
            return Err(AttestationError::BindingMismatch(
                "worker_digest diverge do WorkerExecutionRecord".into(),
            ));
        }
        if self.payload.policy_digest == Digest32::ZERO
            || self.payload.policy_digest != policy.policy_digest
        {
            return Err(AttestationError::BindingMismatch(
                "policy_digest diverge do PolicyBinding".into(),
            ));
        }
        if self.payload.checkpoint_digest == Digest32::ZERO {
            return Err(AttestationError::BindingMismatch(
                "checkpoint_digest nulo no envelope constitucional".into(),
            ));
        }

        // 3. Validar janela temporal estrita (INV-ARKHE-10).
        if self.payload.issued_at < 0
            || self.payload.expires_at <= self.payload.issued_at
            || now_epoch < 0
            || max_window_secs <= 0
        {
            return Err(AttestationError::ExpiredOrOutsideWindow(
                "limites de época inválidos".into(),
            ));
        }
        if now_epoch < self.payload.issued_at {
            return Err(AttestationError::ExpiredOrOutsideWindow(
                "envelope emitido no futuro em relação a now_epoch".into(),
            ));
        }
        if now_epoch > self.payload.expires_at {
            return Err(AttestationError::ExpiredOrOutsideWindow(
                "envelope constitucional expirado".into(),
            ));
        }
        if self
            .payload
            .expires_at
            .saturating_sub(self.payload.issued_at)
            > max_window_secs
        {
            return Err(AttestationError::ExpiredOrOutsideWindow(
                "duração do envelope excede a janela máxima permitida".into(),
            ));
        }

        // 4. Validar evidências tipadas de domínio assinadas no envelope (fail-closed).
        self.validate_signed_domain_evidence(intent)?;

        // 5. Exigir cobertura de 100% dos 18 invariantes com veredito discreto Pass.
        for inv in ArkheInvariant::ALL {
            let outcome = self
                .payload
                .invariant_outcomes
                .get(&inv)
                .copied()
                .unwrap_or(VerificationOutcome::Inconclusive);
            if outcome != VerificationOutcome::Pass {
                return Err(AttestationError::InvariantNotPassed {
                    invariant: inv,
                    outcome,
                });
            }
        }

        Ok(self.payload.agi_metrics.to_authorization_metrics())
    }

    /// Valida estritamente as evidências tipadas de domínio embutidas no envelope assinado
    /// contra a `OperationClass` da intenção e a consistência dos sinais constitucionais.
    fn validate_signed_domain_evidence(&self, intent: &WorkIntent) -> Result<(), AttestationError> {
        let op_class = OperationClass::from_intent_type(&intent.intent_type);
        let dom = &self.payload.domain_evidence;

        // INV-ARKHE-11: separação epistêmico-econômica.
        match &dom.economic_separation {
            Some(ev) if !ev.is_valid() => {
                return Err(AttestationError::InvalidDomainEvidence(
                    "INV-ARKHE-11: economic_separation inválida no envelope assinado".into(),
                ));
            }
            None if op_class == OperationClass::EconomicEffect => {
                return Err(AttestationError::InvalidDomainEvidence(
                    "INV-ARKHE-11: economic_separation obrigatória para EconomicEffect".into(),
                ));
            }
            _ => {}
        }

        // INV-ARKHE-12: independência de compensação do verificador.
        match &dom.compensation_independence {
            Some(ev) if !ev.is_valid() => {
                return Err(AttestationError::InvalidDomainEvidence(
                    "INV-ARKHE-12: compensation_independence inválida no envelope assinado".into(),
                ));
            }
            None if op_class == OperationClass::EconomicEffect => {
                return Err(AttestationError::InvalidDomainEvidence(
                    "INV-ARKHE-12: compensation_independence obrigatória para EconomicEffect"
                        .into(),
                ));
            }
            _ => {}
        }

        let requires_governance_checks = matches!(
            op_class,
            OperationClass::GovernanceRelease | OperationClass::AutonomousExpansion
        );

        // INV-ARKHE-14: verificação independente de reparos e atualizações.
        match &dom.independent_repair {
            Some(ev) if !ev.is_valid_for(&intent.requested_by) => {
                return Err(AttestationError::InvalidDomainEvidence(
                    "INV-ARKHE-14: independent_repair inválida para o solicitante no envelope assinado"
                        .into(),
                ));
            }
            None if requires_governance_checks => {
                return Err(AttestationError::InvalidDomainEvidence(
                    "INV-ARKHE-14: independent_repair obrigatória para GovernanceRelease/AutonomousExpansion"
                        .into(),
                ));
            }
            _ => {}
        }

        // INV-ARKHE-15: integridade de diff de guardrails.
        match &dom.guardrail_diff {
            Some(ev) if !ev.is_valid() => {
                return Err(AttestationError::InvalidDomainEvidence(
                    "INV-ARKHE-15: guardrail_diff inválida no envelope assinado".into(),
                ));
            }
            None if requires_governance_checks => {
                return Err(AttestationError::InvalidDomainEvidence(
                    "INV-ARKHE-15: guardrail_diff obrigatória para GovernanceRelease/AutonomousExpansion"
                        .into(),
                ));
            }
            _ => {}
        }

        // INV-ARKHE-18: limites de replicação supervisionada.
        match &dom.replication_bounds {
            Some(ev) if !ev.is_valid() => {
                return Err(AttestationError::InvalidDomainEvidence(
                    "INV-ARKHE-18: replication_bounds inválida no envelope assinado".into(),
                ));
            }
            None if op_class == OperationClass::AutonomousExpansion => {
                return Err(AttestationError::InvalidDomainEvidence(
                    "INV-ARKHE-18: replication_bounds obrigatória para AutonomousExpansion".into(),
                ));
            }
            _ => {}
        }

        Ok(())
    }
}

/// Combina dois mapas de resultados constitucionais de forma estritamente fail-closed:
/// um invariante só recebe `Pass` se ambos os mapas reportarem `Pass`.
#[must_use]
pub fn intersect_outcomes_fail_closed(
    enforcer_outcomes: &BTreeMap<ArkheInvariant, VerificationOutcome>,
    attested_outcomes: &BTreeMap<ArkheInvariant, VerificationOutcome>,
) -> BTreeMap<ArkheInvariant, VerificationOutcome> {
    ArkheInvariant::ALL
        .into_iter()
        .map(|inv| {
            let a = enforcer_outcomes
                .get(&inv)
                .copied()
                .unwrap_or(VerificationOutcome::Inconclusive);
            let b = attested_outcomes
                .get(&inv)
                .copied()
                .unwrap_or(VerificationOutcome::Inconclusive);
            let merged = match (a, b) {
                (VerificationOutcome::Pass, VerificationOutcome::Pass) => VerificationOutcome::Pass,
                (VerificationOutcome::Fail, _) | (_, VerificationOutcome::Fail) => {
                    VerificationOutcome::Fail
                }
                _ => VerificationOutcome::Inconclusive,
            };
            (inv, merged)
        })
        .collect()
}
