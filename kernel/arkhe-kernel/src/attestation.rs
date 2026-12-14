//! Contrato de atestação constitucional e AGI assinado com Ed25519 em `arkhe-kernel`.
//!
//! Vincula criptograficamente o resumo da intenção (`intent.digest()`), a identidade
//! da requisição (`RequestIdentity` / `operation_id`), o resumo do artefato de worker
//! (`worker.digest()`), os sinais constitucionais verificados, o mapa completo de
//! resultados dos 18 invariantes (`INV-ARKHE-01`..`INV-ARKHE-18`), as métricas formais
//! de transição/perturbação/RSI (`AgiAuthorizationMetrics`) e a janela de expiração.

use std::collections::BTreeMap;

use arkhe_agi_lean_bridge::{
    AgiPerturbedStateMetrics, AgiRsiStepDeltaMetrics, AgiStateMetrics, AgiTransitionMetrics,
};
use arkhe_core::{
    canonical::encode_value,
    enforcement::ConstitutionalSignals,
    invariants::{ArkheInvariant, VerificationOutcome},
    work::WorkIntent,
    worker::WorkerExecutionRecord,
    Digest32, CONSTITUTIONAL_MANIFEST_SHA256,
};
use arkhe_governance::PolicyBinding;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::agi_gate::AgiAuthorizationMetrics;

/// Domínio canônico de separação da assinatura Ed25519 da atestação constitucional.
pub const CONSTITUTIONAL_ATTESTATION_DOMAIN: &[u8] = b"AKG:KERNEL:CONSTITUTIONAL-ATTESTATION:v1\0";

/// Versão canônica do payload de atestação constitucional.
pub const CONSTITUTIONAL_ATTESTATION_VERSION: u16 = 2;

/// Janela temporal máxima padrão (em segundos) para validade de tokens de atestação.
pub const DEFAULT_ATTESTATION_WINDOW_SECS: i64 = 300;

/// Estado AGI quantizado em ponto fixo (milionésimos, `1e6`) serializável na atestação.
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

/// Métricas de perturbação adversarial atestadas pelo serviço verificador isolado.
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

/// Métricas de `step-delta` RSI atestadas pelo serviço verificador isolado.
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
        Self {
            weight_norm_e6: r.weight_norm_e6,
            loss_before_e6: r.loss_before_e6,
            loss_after_e6: r.loss_after_e6,
            entropy_e6: r.entropy_e6,
            min_entropy_e6: r.min_entropy_e6,
            max_entropy_e6: r.max_entropy_e6,
            max_loss_delta_e6: r.max_loss_delta_e6,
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
            min_entropy_e6: r.min_entropy_e6,
            max_entropy_e6: r.max_entropy_e6,
            max_loss_delta_e6: r.max_loss_delta_e6,
        }
    }
}

/// Conjunto completo de métricas AGI atestadas pelo verificador isolado.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestedAgiMetrics {
    pub prev: AttestedAgiState,
    pub prev_violations: u64,
    pub next: AttestedAgiState,
    pub next_violations: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub perturbed: Option<AttestedPerturbedState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rsi_step_delta: Option<AttestedRsiStepDelta>,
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
            perturbed: self.perturbed.map(Into::into),
            rsi_step_delta: self.rsi_step_delta.map(Into::into),
        }
    }
}

impl From<AgiAuthorizationMetrics> for AttestedAgiMetrics {
    fn from(m: AgiAuthorizationMetrics) -> Self {
        Self {
            prev: m.transition.prev.into(),
            prev_violations: m.transition.prev_violations,
            next: m.transition.next.into(),
            next_violations: m.transition.next_violations,
            perturbed: m.perturbed.map(Into::into),
            rsi_step_delta: m.rsi_step_delta.map(Into::into),
        }
    }
}

/// Proveniência criptográfica do motor efetivamente executado para um invariante constitucional.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestedEngineProvenance {
    /// Descritor canônico do motor executado (`rust_native:...`, `wasm_verifier:...` ou `lean4_bridge:...`).
    pub engine_descriptor: String,
    /// Resumo SHA-256 em hexadecimal minúsculo (64 caracteres) do artefato verificador executado.
    pub artifact_sha256: String,
}

impl AttestedEngineProvenance {
    /// Valida sintaticamente o descritor do motor e o resumo SHA-256 (64 hex minúsculos).
    pub fn validate(&self) -> Result<(), String> {
        let valid_prefix = ["rust_native:", "wasm_verifier:", "lean4_bridge:"]
            .iter()
            .any(|prefix| {
                self.engine_descriptor
                    .strip_prefix(prefix)
                    .is_some_and(|rest| !rest.trim().is_empty())
            });
        if !valid_prefix {
            return Err(format!(
                "descritor de motor inválido: '{}'",
                self.engine_descriptor
            ));
        }
        if !is_valid_sha256_hex(&self.artifact_sha256) {
            return Err(format!(
                "artifact_sha256 inválido (esperados 64 caracteres hexadecimais minúsculos): '{}'",
                self.artifact_sha256
            ));
        }
        Ok(())
    }
}

/// Verifica se uma string é um resumo SHA-256 canônico de 64 dígitos hexadecimais minúsculos.
#[must_use]
pub fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Constrói o mapa base de proveniência `rust_native:` para os 18 invariantes avaliados
/// pelo [`arkhe_core::enforcement::ConstitutionalEnforcer`] com o SHA-256 do manifesto constitucional.
#[must_use]
pub fn default_rust_native_provenance() -> BTreeMap<ArkheInvariant, AttestedEngineProvenance> {
    ArkheInvariant::ALL
        .into_iter()
        .map(|inv| {
            let verifier_id = match inv {
                ArkheInvariant::InvArkhe01
                | ArkheInvariant::InvArkhe02
                | ArkheInvariant::InvArkhe03
                | ArkheInvariant::InvArkhe04
                | ArkheInvariant::InvArkhe05
                | ArkheInvariant::InvArkhe06
                | ArkheInvariant::InvArkhe16 => "tcb-epistemic-verifier",
                ArkheInvariant::InvArkhe07
                | ArkheInvariant::InvArkhe08
                | ArkheInvariant::InvArkhe09
                | ArkheInvariant::InvArkhe10 => "kernel-confinement-verifier",
                ArkheInvariant::InvArkhe11
                | ArkheInvariant::InvArkhe12
                | ArkheInvariant::InvArkhe13 => "epistemic-economic-separation-verifier",
                ArkheInvariant::InvArkhe14
                | ArkheInvariant::InvArkhe15
                | ArkheInvariant::InvArkhe17 => "governance-gate-verifier",
                ArkheInvariant::InvArkhe18 => "anti-autonomous-expansion-verifier",
            };
            (
                inv,
                AttestedEngineProvenance {
                    engine_descriptor: format!("rust_native:{verifier_id}"),
                    artifact_sha256: CONSTITUTIONAL_MANIFEST_SHA256.to_string(),
                },
            )
        })
        .collect()
}

/// Carga canônica assinada pelo serviço verificador isolado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConstitutionalAttestationPayload {
    pub version: u16,
    pub intent_digest: Digest32,
    pub operation_id: Digest32,
    pub request_identity: Digest32,
    pub worker_digest: Digest32,
    pub policy_digest: Digest32,
    pub signals: ConstitutionalSignals,
    pub invariant_outcomes: BTreeMap<ArkheInvariant, VerificationOutcome>,
    pub engine_provenance: BTreeMap<ArkheInvariant, AttestedEngineProvenance>,
    pub agi_metrics: AttestedAgiMetrics,
    pub issued_at: i64,
    pub expires_at: i64,
}

impl ConstitutionalAttestationPayload {
    /// Serialização canônica usada na assinatura Ed25519 com separação de domínio.
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>, AttestationError> {
        let value = serde_json::to_value(self)
            .map_err(|err| AttestationError::Serialization(err.to_string()))?;
        let mut msg = Vec::from(CONSTITUTIONAL_ATTESTATION_DOMAIN);
        msg.extend_from_slice(&encode_value(&value));
        Ok(msg)
    }
}

/// Erros determinísticos (fail-closed) na verificação de atestação constitucional assinada.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AttestationError {
    #[error("FAIL_CLOSED: versão de atestação inválida: {0}")]
    InvalidVersion(u16),
    #[error("FAIL_CLOSED: assinatura Ed25519 da atestação inválida: {0}")]
    InvalidSignature(String),
    #[error("FAIL_CLOSED: vínculo criptográfico da atestação divergente: {0}")]
    BindingMismatch(String),
    #[error("FAIL_CLOSED: INV-ARKHE-07 identidade de requisição nula ou inválida na atestação")]
    ZeroIdentity,
    #[error("FAIL_CLOSED: INV-ARKHE-10 atestação expirada ou fora da janela temporal: {0}")]
    ExpiredOrOutsideWindow(String),
    #[error(
        "FAIL_CLOSED: invariante {} sem aprovação na atestação ({outcome:?})",
        invariant.id()
    )]
    InvariantNotPassed {
        invariant: ArkheInvariant,
        outcome: VerificationOutcome,
    },
    #[error(
        "FAIL_CLOSED: proveniência de motor inválida ou ausente para {}: {reason}",
        invariant.id()
    )]
    InvalidEngineProvenance {
        invariant: ArkheInvariant,
        reason: String,
    },
    #[error("FAIL_CLOSED: erro de serialização da atestação: {0}")]
    Serialization(String),
}

/// Pacote de atestação constitucional e AGI assinado com Ed25519 pelo verificador isolado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedConstitutionalAttestation {
    pub payload: ConstitutionalAttestationPayload,
    /// Assinatura Ed25519 (64 bytes em hexadecimal) sobre `canonical_signing_bytes()`.
    pub signature_hex: String,
}

impl SignedConstitutionalAttestation {
    /// Assina o payload canônico usando a chave privada Ed25519 do verificador isolado.
    pub fn sign(
        payload: ConstitutionalAttestationPayload,
        signing_key: &SigningKey,
    ) -> Result<Self, AttestationError> {
        let msg = payload.canonical_signing_bytes()?;
        let signature = signing_key.sign(&msg);
        Ok(Self {
            payload,
            signature_hex: hex::encode(signature.to_bytes()),
        })
    }

    /// Verifica estritamente a assinatura Ed25519, todos os vínculos criptográficos,
    /// a janela temporal (`INV-ARKHE-10`), a identidade única (`INV-ARKHE-07`) e o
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
                "assinatura Ed25519 rejeitada para o payload de atestação".into(),
            )
        })?;

        // 2. Validar versão e vínculos criptográficos.
        if self.payload.version != CONSTITUTIONAL_ATTESTATION_VERSION {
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
                "atestação emitida no futuro em relação a now_epoch".into(),
            ));
        }
        if now_epoch > self.payload.expires_at {
            return Err(AttestationError::ExpiredOrOutsideWindow(
                "token de atestação expirado".into(),
            ));
        }
        if self
            .payload
            .expires_at
            .saturating_sub(self.payload.issued_at)
            > max_window_secs
        {
            return Err(AttestationError::ExpiredOrOutsideWindow(
                "duração do token excede a janela máxima permitida".into(),
            ));
        }

        // 4. Exigir cobertura de 100% dos 18 invariantes com veredito discreto Pass
        //    e proveniência criptográfica válida do motor efetivamente executado.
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
            let Some(prov) = self.payload.engine_provenance.get(&inv) else {
                return Err(AttestationError::InvalidEngineProvenance {
                    invariant: inv,
                    reason: "proveniência ausente na atestação".into(),
                });
            };
            if let Err(reason) = prov.validate() {
                return Err(AttestationError::InvalidEngineProvenance {
                    invariant: inv,
                    reason,
                });
            }
        }

        Ok(self.payload.agi_metrics.to_authorization_metrics())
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
