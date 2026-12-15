//! Evidências tipadas de domínio para os invariantes constitucionais
//! `INV-ARKHE-11`, `INV-ARKHE-12`, `INV-ARKHE-14`, `INV-ARKHE-15` e `INV-ARKHE-18`.
//!
//! Substitui qualquer derivação sintética a partir de sinalizadores genéricos do portão
//! por contratos determinísticos verificáveis (zero `unsafe`, zero ponto flutuante) com
//! semântica estritamente fail-closed quando ausentes ou inválidos.

use arkhe_core::{Digest32, VerificationOutcome};
use serde::{Deserialize, Serialize};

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
