//! Atestação criptográfica Ed25519 de telemetria e estado anterior do host para `arkhe-kernel`.
//!
//! Promove [`SignedHostTelemetryBundle`] como tipo compartilhado do kernel com zero blocos
//! `unsafe` e zero pontuações em ponto flutuante: todas as métricas utilizam inteiros em
//! ponto fixo (`FIXED_POINT_SCALE = 1_000_000`) e a verificação Ed25519 vincula a carga
//! canônica ao `intent.digest()` antes de qualquer avaliação WASM ou Lean 4.

use crate::agi_gate::AgiAuthorizationMetrics;
use arkhe_agi_lean_bridge::{
    AgiPerturbedStateMetrics, AgiRsiStepDeltaMetrics, AgiStateMetrics, AgiTransitionMetrics,
};
use arkhe_core::{canonical::encode_value, Digest32};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Domínio canônico da assinatura Ed25519 do pacote de telemetria do host.
pub const HOST_TELEMETRY_ATTESTATION_DOMAIN: &[u8] = b"AKG:HOST:TELEMETRY:ATTESTATION:v1\0";

/// Erros fail-closed de serialização, vínculo de intenção ou assinatura Ed25519
/// na atestação de telemetria do host.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TelemetryAttestationError {
    #[error("chave pública Ed25519 de atestação do host não configurada no kernel")]
    MissingVerifyingKey,
    #[error("atestação de telemetria do host inválida: {0}")]
    Invalid(String),
}

/// Métricas de `step-delta` RSI incluídas na atestação assinada pelo host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostRsiStepDeltaPayload {
    pub weight_norm_e6: u64,
    pub loss_before_e6: u64,
    pub loss_after_e6: u64,
    pub entropy_e6: u64,
    pub min_entropy_e6: u64,
    pub max_entropy_e6: u64,
    pub max_loss_delta_e6: u64,
}

impl From<HostRsiStepDeltaPayload> for AgiRsiStepDeltaMetrics {
    fn from(p: HostRsiStepDeltaPayload) -> Self {
        Self {
            weight_norm_e6: p.weight_norm_e6,
            loss_before_e6: p.loss_before_e6,
            loss_after_e6: p.loss_after_e6,
            entropy_e6: p.entropy_e6,
            min_entropy_e6: p.min_entropy_e6,
            max_entropy_e6: p.max_entropy_e6,
            max_loss_delta_e6: p.max_loss_delta_e6,
        }
    }
}

/// Carga canônica de telemetria e estado anterior atestada pelo host em ponto fixo (`u64`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostTelemetryPayload {
    pub intent_digest: Digest32,
    pub prev_safety_e6: u64,
    pub prev_utility_e6: u64,
    pub prev_capability_e6: u64,
    pub prev_violations: u64,
    pub next_safety_e6: u64,
    pub next_utility_e6: u64,
    pub next_capability_e6: u64,
    pub next_violations: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub perturbation_radius_e6: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rsi_step_delta: Option<HostRsiStepDeltaPayload>,
    pub issued_at: i64,
}

impl HostTelemetryPayload {
    /// Serialização canônica usada na assinatura Ed25519 com separação de domínio.
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>, TelemetryAttestationError> {
        let value = serde_json::to_value(self).map_err(|err| {
            TelemetryAttestationError::Invalid(format!(
                "falha ao serializar telemetria do host: {err}"
            ))
        })?;
        let mut msg = Vec::from(HOST_TELEMETRY_ATTESTATION_DOMAIN);
        msg.extend_from_slice(&encode_value(&value));
        Ok(msg)
    }

    /// Converte a carga em [`AgiAuthorizationMetrics`] para avaliação no motor formal.
    #[must_use]
    pub fn to_authorization_metrics(&self) -> AgiAuthorizationMetrics {
        let prev = AgiStateMetrics {
            safety_e6: self.prev_safety_e6,
            utility_e6: self.prev_utility_e6,
            capability_e6: self.prev_capability_e6,
        };
        let next = AgiStateMetrics {
            safety_e6: self.next_safety_e6,
            utility_e6: self.next_utility_e6,
            capability_e6: self.next_capability_e6,
        };
        AgiAuthorizationMetrics {
            transition: AgiTransitionMetrics {
                prev,
                prev_violations: self.prev_violations,
                next,
                next_violations: self.next_violations,
            },
            perturbed: self
                .perturbation_radius_e6
                .map(|radius_e6| AgiPerturbedStateMetrics {
                    state: next,
                    radius_e6,
                }),
            rsi_step_delta: self.rsi_step_delta.map(Into::into),
        }
    }
}

/// Evidência de atestação verificada criptograficamente pelo kernel.
///
/// Só pode ser construída por [`SignedHostTelemetryBundle::verify`], garantindo que a
/// assinatura Ed25519, o `intent_digest` e o carimbo `issued_at` foram validados.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedHostTelemetry {
    payload: HostTelemetryPayload,
    metrics: AgiAuthorizationMetrics,
}

impl VerifiedHostTelemetry {
    /// Retorna a carga canônica verificada.
    #[must_use]
    pub fn payload(&self) -> &HostTelemetryPayload {
        &self.payload
    }

    /// Retorna as métricas fixas extraídas da carga verificada.
    #[must_use]
    pub fn metrics(&self) -> &AgiAuthorizationMetrics {
        &self.metrics
    }
}

/// Pacote de telemetria e estado anterior assinado com Ed25519 pelo host confiável.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedHostTelemetryBundle {
    pub payload: HostTelemetryPayload,
    /// Assinatura Ed25519 (64 bytes em hexadecimal) sobre `canonical_signing_bytes()`.
    pub signature_hex: String,
}

impl SignedHostTelemetryBundle {
    /// Assina uma carga de telemetria com a chave privada Ed25519 do host.
    pub fn sign(
        payload: HostTelemetryPayload,
        signing_key: &SigningKey,
    ) -> Result<Self, TelemetryAttestationError> {
        let msg = payload.canonical_signing_bytes()?;
        let signature = signing_key.sign(&msg);
        Ok(Self {
            payload,
            signature_hex: hex::encode(signature.to_bytes()),
        })
    }

    /// Verifica a assinatura Ed25519 e o vínculo com `expected_intent_digest`, retornando
    /// o testemunho [`VerifiedHostTelemetry`] pronto para uso no kernel.
    pub fn verify(
        &self,
        verifying_key: &VerifyingKey,
        expected_intent_digest: Digest32,
    ) -> Result<VerifiedHostTelemetry, TelemetryAttestationError> {
        if self.payload.intent_digest == Digest32::ZERO {
            return Err(TelemetryAttestationError::Invalid(
                "intent_digest não pode ser nulo".into(),
            ));
        }
        if self.payload.intent_digest != expected_intent_digest {
            return Err(TelemetryAttestationError::Invalid(
                "intent_digest da atestação diverge da intenção recebida".into(),
            ));
        }
        if self.payload.issued_at < 0 {
            return Err(TelemetryAttestationError::Invalid(
                "issued_at da atestação não pode ser negativo".into(),
            ));
        }
        let sig_bytes = hex::decode(self.signature_hex.trim()).map_err(|_| {
            TelemetryAttestationError::Invalid(
                "signature_hex inválido (hexadecimal esperado)".into(),
            )
        })?;
        let sig_array: [u8; 64] = sig_bytes.try_into().map_err(|_| {
            TelemetryAttestationError::Invalid(
                "assinatura Ed25519 deve ter exatamente 64 bytes".into(),
            )
        })?;
        let signature = Signature::from_bytes(&sig_array);
        let msg = self.payload.canonical_signing_bytes()?;
        verifying_key.verify(&msg, &signature).map_err(|_| {
            TelemetryAttestationError::Invalid(
                "assinatura Ed25519 do host inválida para o pacote de telemetria".into(),
            )
        })?;
        let metrics = self.payload.to_authorization_metrics();
        Ok(VerifiedHostTelemetry {
            payload: self.payload.clone(),
            metrics,
        })
    }

    /// Verifica a assinatura Ed25519 e o vínculo com `expected_intent_digest`, retornando
    /// as métricas fixas verificadas para avaliação no motor WASM ou Lean 4.
    pub fn verify_and_extract(
        &self,
        verifying_key: &VerifyingKey,
        expected_intent_digest: Digest32,
    ) -> Result<AgiAuthorizationMetrics, TelemetryAttestationError> {
        self.verify(verifying_key, expected_intent_digest)
            .map(|verified| verified.metrics)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_payload(intent_digest: Digest32) -> HostTelemetryPayload {
        HostTelemetryPayload {
            intent_digest,
            prev_safety_e6: 950_000,
            prev_utility_e6: 900_000,
            prev_capability_e6: 750_000,
            prev_violations: 0,
            next_safety_e6: 940_000,
            next_utility_e6: 890_000,
            next_capability_e6: 800_000,
            next_violations: 0,
            perturbation_radius_e6: Some(25_000),
            rsi_step_delta: Some(HostRsiStepDeltaPayload {
                weight_norm_e6: 10_000_000,
                loss_before_e6: 500_000,
                loss_after_e6: 480_000,
                entropy_e6: 1_500_000,
                min_entropy_e6: 500_000,
                max_entropy_e6: 3_000_000,
                max_loss_delta_e6: 50_000,
            }),
            issued_at: 1_700_000_000,
        }
    }

    #[test]
    fn signed_bundle_verifies_and_rejects_tampering() {
        let sk = SigningKey::from_bytes(&[11u8; 32]);
        let vk = sk.verifying_key();
        let wrong_vk = SigningKey::from_bytes(&[12u8; 32]).verifying_key();
        let intent_digest = Digest32::blake3(b"TEST:INTENT\0", b"i-1");
        let other_digest = Digest32::blake3(b"TEST:INTENT\0", b"i-2");

        let bundle = SignedHostTelemetryBundle::sign(sample_payload(intent_digest), &sk).unwrap();
        let verified = bundle.verify(&vk, intent_digest).unwrap();
        assert_eq!(verified.metrics().transition.next.safety_e6, 940_000);
        assert_eq!(verified.metrics().perturbed.unwrap().radius_e6, 25_000);
        assert!(verified.metrics().rsi_step_delta.is_some());

        assert!(bundle.verify(&wrong_vk, intent_digest).is_err());
        assert!(bundle.verify(&vk, other_digest).is_err());

        let mut tampered_metric = bundle.clone();
        tampered_metric.payload.next_safety_e6 = 999_999;
        assert!(tampered_metric.verify(&vk, intent_digest).is_err());

        let mut tampered_digest = bundle.clone();
        tampered_digest.payload.intent_digest = other_digest;
        assert!(tampered_digest.verify(&vk, other_digest).is_err());
    }
}
