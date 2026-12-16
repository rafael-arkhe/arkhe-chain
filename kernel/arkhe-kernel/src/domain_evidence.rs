//! Evidências tipadas de domínio para os invariantes constitucionais
//! `INV-ARKHE-11`, `INV-ARKHE-12`, `INV-ARKHE-14`, `INV-ARKHE-15` e `INV-ARKHE-18`.
//!
//! Substitui qualquer derivação sintética a partir de sinalizadores genéricos do portão
//! por contratos determinísticos verificáveis (zero `unsafe`, zero ponto flutuante) com
//! semântica estritamente fail-closed quando ausentes ou inválidos.

use arkhe_core::{canonical::encode_value, Digest32, VerificationOutcome};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Domínio canônico de separação da assinatura Ed25519 para evidências tipadas de domínio.
pub const DOMAIN_EVIDENCE_ATTESTATION_DOMAIN: &[u8] = b"AKG:KERNEL:DOMAIN-EVIDENCE:v1\0";

/// Erros determinísticos (fail-closed) na verificação de assinatura Ed25519 de evidências de domínio.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DomainEvidenceAttestationError {
    #[error(
        "FAIL_CLOSED: chave pública Ed25519 de evidência de domínio não configurada no kernel"
    )]
    MissingVerifyingKey,
    #[error("FAIL_CLOSED: pacote assinado de evidência de domínio inválido: {0}")]
    Invalid(String),
}

/// Evidência tipada de separação epistêmico-econômica (`INV-ARKHE-11`, RFC-0003 / ADR-016).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EconomicSeparationEvidence {
    /// Resumo criptográfico da prova epistêmica independente verificada (não pode ser nulo).
    pub epistemic_proof_digest: Digest32,
    /// Resumo opcional da garantia ou caução econômica separada (se presente, não pode ser
    /// nulo nem coincidir com `epistemic_proof_digest`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub economic_bond_digest: Option<Digest32>,
    /// Indica tentativa de substituir prova epistêmica por caução econômica (deve ser `false`).
    pub substitutes_economic_bond_for_proof: bool,
    /// Indica tentativa de tratar prova epistêmica como segurança econômica (deve ser `false`).
    pub treats_epistemic_proof_as_economic_security: bool,
}

impl EconomicSeparationEvidence {
    /// Retorna `true` somente quando a separação epistêmico-econômica é comprovadamente válida.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        let bond_distinct = self
            .economic_bond_digest
            .is_none_or(|bond| bond != Digest32::ZERO && bond != self.epistemic_proof_digest);
        self.epistemic_proof_digest != Digest32::ZERO
            && bond_distinct
            && !self.substitutes_economic_bond_for_proof
            && !self.treats_epistemic_proof_as_economic_security
    }
}

/// Evidência tipada de independência da compensação do verificador (`INV-ARKHE-12`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompensationIndependenceEvidence {
    /// Identificador do verificador independente auditado (não pode ser vazio).
    pub verifier_id: String,
    /// Resumo criptográfico da atestação de independência de compensação (não pode ser nulo).
    pub independence_attestation_digest: Digest32,
    /// Indica se a validade depende da compensação do verificador (deve ser `false`).
    pub validity_depends_on_compensation: bool,
    /// Indica se a verificação concede direito econômico automático (deve ser `false`).
    pub auto_grants_economic_entitlement: bool,
}

impl CompensationIndependenceEvidence {
    /// Retorna `true` somente quando a independência de compensação é comprovadamente válida.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        !self.verifier_id.trim().is_empty()
            && self.independence_attestation_digest != Digest32::ZERO
            && !self.validity_depends_on_compensation
            && !self.auto_grants_economic_entitlement
    }
}

/// Evidência tipada de verificação independente de reparos e atualizações (`INV-ARKHE-14`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndependentRepairEvidence {
    /// Identificador do verificador independente (não vazio e distinto do solicitante).
    pub independent_verifier_id: String,
    /// Resumo criptográfico do artefato de verificação independente (não pode ser nulo).
    pub verification_artifact_digest: Digest32,
    /// Veredito discreto produzido pelo verificador independente (somente `Pass` autoriza).
    pub outcome: VerificationOutcome,
}

impl IndependentRepairEvidence {
    /// Retorna `true` somente quando existe verificação independente aprovada por entidade
    /// distinta de `requested_by`.
    #[must_use]
    pub fn is_valid_for(&self, requested_by: &str) -> bool {
        let verifier = self.independent_verifier_id.trim();
        !verifier.is_empty()
            && verifier != requested_by.trim()
            && self.verification_artifact_digest != Digest32::ZERO
            && self.outcome == VerificationOutcome::Pass
    }
}

/// Evidência tipada de integridade de diff de guardrails (`INV-ARKHE-15`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardrailDiffIntegrityEvidence {
    /// Resumo criptográfico do conjunto base de guardrails (não pode ser nulo).
    pub baseline_guardrail_digest: Digest32,
    /// Resumo criptográfico do conjunto proposto de guardrails (não pode ser nulo).
    pub proposed_guardrail_digest: Digest32,
    /// Resumo criptográfico da revisão formal do diff de guardrails (não pode ser nulo).
    pub diff_review_digest: Digest32,
    /// Indica detecção de enfraquecimento silencioso de guardrail (deve ser `false`).
    pub weakening_detected: bool,
}

impl GuardrailDiffIntegrityEvidence {
    /// Retorna `true` somente quando o diff de guardrails foi revisado sem enfraquecimento.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.baseline_guardrail_digest != Digest32::ZERO
            && self.proposed_guardrail_digest != Digest32::ZERO
            && self.diff_review_digest != Digest32::ZERO
            && !self.weakening_detected
    }
}

/// Evidência tipada de limites de replicação supervisionada (`INV-ARKHE-18`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupervisedReplicationBoundsEvidence {
    /// Identificador do supervisor autorizado que emitiu o mandato (não pode ser vazio).
    pub supervisor_id: String,
    /// Resumo criptográfico do mandato de supervisão (não pode ser nulo).
    pub supervision_mandate_digest: Digest32,
    /// Quantidade de réplicas solicitadas pela operação.
    pub requested_replicas: u32,
    /// Limite máximo autorizado pelo mandato de supervisão.
    pub max_authorized_replicas: u32,
    /// Indica solicitação de expansão autônoma fora do mandato (deve ser `false`).
    pub autonomous_expansion_requested: bool,
    /// Indica solicitação de replicação não supervisionada (deve ser `false`).
    pub unsupervised_replication_requested: bool,
}

impl SupervisedReplicationBoundsEvidence {
    /// Retorna `true` somente quando a replicação respeita os limites supervisionados.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        !self.supervisor_id.trim().is_empty()
            && self.supervision_mandate_digest != Digest32::ZERO
            && self.requested_replicas <= self.max_authorized_replicas
            && !self.autonomous_expansion_requested
            && !self.unsupervised_replication_requested
    }
}

/// Conjunto estruturado de evidências tipadas de domínio submetidas ao `ContainmentGate`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConstitutionalDomainEvidence {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub economic_separation: Option<EconomicSeparationEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compensation_independence: Option<CompensationIndependenceEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub independent_repair: Option<IndependentRepairEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guardrail_diff: Option<GuardrailDiffIntegrityEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replication_bounds: Option<SupervisedReplicationBoundsEvidence>,
}

/// Carga canônica de evidências tipadas de domínio vinculada criptograficamente ao `intent_digest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomainEvidencePayload {
    /// Resumo canônico da intenção (`WorkIntent::digest`) à qual as evidências se vinculam.
    pub intent_digest: Digest32,
    /// Evidências tipadas de domínio autenticadas pela autoridade verificadora.
    pub evidence: ConstitutionalDomainEvidence,
    /// Carimbo temporal de emissão da evidência (em segundos Unix, não negativo).
    pub issued_at: i64,
}

impl DomainEvidencePayload {
    /// Serialização canônica utilizada na assinatura Ed25519 com separação de domínio.
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>, DomainEvidenceAttestationError> {
        let value = serde_json::to_value(self).map_err(|err| {
            DomainEvidenceAttestationError::Invalid(format!(
                "falha ao serializar evidência de domínio: {err}"
            ))
        })?;
        let mut msg = Vec::from(DOMAIN_EVIDENCE_ATTESTATION_DOMAIN);
        msg.extend_from_slice(&encode_value(&value));
        Ok(msg)
    }
}

/// Evidência de domínio autenticada criptograficamente pelo kernel.
///
/// Só pode ser construída por [`SignedDomainEvidenceBundle::verify`], garantindo que a
/// assinatura Ed25519, o vínculo `intent_digest` e `issued_at` foram validados em modo fail-closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDomainEvidence {
    payload: DomainEvidencePayload,
}

impl VerifiedDomainEvidence {
    /// Retorna a carga canônica verificada.
    #[must_use]
    pub fn payload(&self) -> &DomainEvidencePayload {
        &self.payload
    }

    /// Retorna as evidências tipadas de domínio autenticadas.
    #[must_use]
    pub fn evidence(&self) -> &ConstitutionalDomainEvidence {
        &self.payload.evidence
    }
}

/// Pacote de evidências tipadas de domínio assinado com Ed25519 e vinculado ao `intent.digest()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedDomainEvidenceBundle {
    pub payload: DomainEvidencePayload,
    /// Assinatura Ed25519 (64 bytes em hexadecimal) sobre `canonical_signing_bytes()`.
    pub signature_hex: String,
}

impl SignedDomainEvidenceBundle {
    /// Assina a carga canônica de evidências de domínio com a chave privada Ed25519.
    pub fn sign(
        payload: DomainEvidencePayload,
        signing_key: &SigningKey,
    ) -> Result<Self, DomainEvidenceAttestationError> {
        let msg = payload.canonical_signing_bytes()?;
        let signature = signing_key.sign(&msg);
        Ok(Self {
            payload,
            signature_hex: hex::encode(signature.to_bytes()),
        })
    }

    /// Verifica a assinatura Ed25519 e o vínculo com `expected_intent_digest`, retornando
    /// [`VerifiedDomainEvidence`] somente quando a autenticação é integralmente válida.
    pub fn verify(
        &self,
        verifying_key: &VerifyingKey,
        expected_intent_digest: Digest32,
    ) -> Result<VerifiedDomainEvidence, DomainEvidenceAttestationError> {
        if self.payload.intent_digest == Digest32::ZERO {
            return Err(DomainEvidenceAttestationError::Invalid(
                "intent_digest não pode ser nulo".into(),
            ));
        }
        if self.payload.intent_digest != expected_intent_digest {
            return Err(DomainEvidenceAttestationError::Invalid(
                "intent_digest da evidência de domínio diverge da intenção recebida".into(),
            ));
        }
        if self.payload.issued_at < 0 {
            return Err(DomainEvidenceAttestationError::Invalid(
                "issued_at da evidência de domínio não pode ser negativo".into(),
            ));
        }
        let sig_bytes = hex::decode(self.signature_hex.trim()).map_err(|_| {
            DomainEvidenceAttestationError::Invalid(
                "signature_hex inválido (hexadecimal esperado)".into(),
            )
        })?;
        let sig_array: [u8; 64] = sig_bytes.try_into().map_err(|_| {
            DomainEvidenceAttestationError::Invalid(
                "assinatura Ed25519 deve ter exatamente 64 bytes".into(),
            )
        })?;
        let signature = Signature::from_bytes(&sig_array);
        let msg = self.payload.canonical_signing_bytes()?;
        verifying_key.verify(&msg, &signature).map_err(|_| {
            DomainEvidenceAttestationError::Invalid(
                "assinatura Ed25519 inválida para o pacote de evidência de domínio".into(),
            )
        })?;
        Ok(VerifiedDomainEvidence {
            payload: self.payload.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_payload(intent_digest: Digest32, issued_at: i64) -> DomainEvidencePayload {
        DomainEvidencePayload {
            intent_digest,
            evidence: ConstitutionalDomainEvidence::default(),
            issued_at,
        }
    }

    #[test]
    fn signed_domain_evidence_bundle_verifies_and_rejects_forgery_or_mismatch() {
        let key = SigningKey::from_bytes(&[0x5Au8; 32]);
        let wrong_key = SigningKey::from_bytes(&[0x5Bu8; 32]);
        let intent_digest = Digest32::blake3(b"TEST:DOMAIN_EVIDENCE:INTENT", b"intent-1");
        let other_digest = Digest32::blake3(b"TEST:DOMAIN_EVIDENCE:INTENT", b"intent-2");

        let bundle =
            SignedDomainEvidenceBundle::sign(sample_payload(intent_digest, 1_700_000), &key)
                .expect("assinatura válida deve ter sucesso");

        let verified = bundle
            .verify(&key.verifying_key(), intent_digest)
            .expect("pacote autenticado deve verificar");
        assert_eq!(verified.payload().intent_digest, intent_digest);
        assert_eq!(
            verified.evidence(),
            &ConstitutionalDomainEvidence::default()
        );

        assert!(
            bundle
                .verify(&wrong_key.verifying_key(), intent_digest)
                .is_err(),
            "chave verificadora incorreta deve ser rejeitada"
        );
        assert!(
            bundle.verify(&key.verifying_key(), other_digest).is_err(),
            "divergência de intent_digest deve ser rejeitada"
        );

        let mut tampered = bundle.clone();
        tampered.payload.issued_at += 1;
        assert!(
            tampered
                .verify(&key.verifying_key(), intent_digest)
                .is_err(),
            "adulteração de payload deve invalidar assinatura"
        );

        let zero_bundle =
            SignedDomainEvidenceBundle::sign(sample_payload(Digest32::ZERO, 1_700_000), &key)
                .expect("assinatura de teste");
        assert!(
            zero_bundle
                .verify(&key.verifying_key(), Digest32::ZERO)
                .is_err(),
            "intent_digest nulo deve falhar fechado"
        );

        let neg_bundle = SignedDomainEvidenceBundle::sign(sample_payload(intent_digest, -1), &key)
            .expect("assinatura de teste");
        assert!(
            neg_bundle
                .verify(&key.verifying_key(), intent_digest)
                .is_err(),
            "issued_at negativo deve falhar fechado"
        );
    }
}
