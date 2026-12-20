//! Seam de evidência semântica (`semantic_measure_receipt_v1`) para o kernel Arkhe.
//!
//! Contratos explícitos (todos fail-closed, zero `unsafe`, zero ponto flutuante):
//! 1. `policy_digest` não é invalidação automática por si só: `SemanticActionGate::verify`
//!    compara explicitamente `envelope.policy_digest` com `current_policy_hash` e rejeita
//!    com `REJECTED_POLICY_STALE` quando divergem.
//! 2. `definition_version` não é string solta: deve resolver no [`DefinitionRegistry`]
//!    (`resolve_definition(measure_id, version) -> Result<DefinitionMeta, SemanticGateError>`)
//!    e bater com `definition_hash`; caso contrário, `REJECTED_DEFINITION_UNCERTIFIED`.
//! 3. Drift semântico é comparação determinística de campos (sem embeddings):
//!    `claim.asserted_definition_version != evidence.definition_version` falha com
//!    `REJECTED_DEFINITION_VERSION_DRIFT`.
//! 4. `lineage_available == false` não invalida um receipt bem-formado, mas deriva
//!    explicitamente [`SemanticEvidenceStanding::Reported`] (nunca `Measured`).
//! 5. Fonte de verdade: este módulo Rust é o gate autoritativo on-line; qualquer check
//!    em `python/arkhe-validators/src/arkhe_validators/epistemic_v2.py` é espelho offline
//!    do mesmo contrato JSON (`kind = "semantic_measure_receipt_v1"`).

use std::collections::HashMap;

use arkhe_core::{canonical::encode_value, evidence::EvidenceEnvelope, Digest32};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// `kind` canônico do [`EvidenceEnvelope`] para recibos de camada semântica.
pub const SEMANTIC_MEASURE_RECEIPT_KIND: &str = "semantic_measure_receipt_v1";

/// Domínio canônico de separação da assinatura Ed25519 do servidor/oráculo semântico.
pub const SEMANTIC_EVIDENCE_DOMAIN: &[u8] = b"AKG:KERNEL:SEMANTIC-EVIDENCE:v1\0";

/// Estado epistêmico derivado pelo gate (nunca confiado do caller).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SemanticEvidenceStanding {
    Measured,
    Reported,
}

/// Erro determinístico e nomeado do [`SemanticActionGate`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SemanticGateError {
    #[error("REJECTED_INVALID_DIGEST: {0}")]
    RejectedInvalidDigest(&'static str),
    #[error("REJECTED_INVALID_KIND: esperado {SEMANTIC_MEASURE_RECEIPT_KIND}, recebido {0}")]
    RejectedInvalidKind(String),
    #[error("REJECTED_INVALID_SIGNATURE: assinatura Ed25519 da camada semântica inválida")]
    RejectedInvalidSignature,
    #[error("REJECTED_SQL_UNVERIFIABLE: sql_hash não coincide com sha256(sql_canonical)")]
    RejectedSqlUnverifiable,
    #[error("REJECTED_DEFINITION_UNCERTIFIED: definição {measure_id}@{definition_version} não certificada")]
    RejectedDefinitionUncertified {
        measure_id: String,
        definition_version: String,
    },
    #[error("REJECTED_DEFINITION_VERSION_DRIFT: claim={asserted}, evidence={actual}")]
    RejectedDefinitionVersionDrift { asserted: String, actual: String },
    #[error("REJECTED_POLICY_STALE: policy_digest do recibo diverge da política vigente")]
    RejectedPolicyStale,
    #[error("REJECTED_PAYLOAD_MISMATCH: payload_digest ou policy_digest do envelope diverge do recibo")]
    RejectedPayloadMismatch,
}

/// Metadados certificados resolvidos pelo [`DefinitionRegistry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefinitionMeta {
    pub measure_id: String,
    pub definition_version: String,
    pub definition_hash: Digest32,
}

/// Contrato de resolução `definition_version -> definition_hash`.
pub trait DefinitionRegistry: Send + Sync {
    fn resolve_definition(
        &self,
        measure_id: &str,
        version: &str,
    ) -> Result<DefinitionMeta, SemanticGateError>;
}

/// Implementação em memória para testes e bootstrap (substituível por registry assinado).
#[derive(Debug, Default)]
pub struct InMemoryDefinitionRegistry {
    entries: HashMap<(String, String), DefinitionMeta>,
}

impl InMemoryDefinitionRegistry {
    pub fn insert(&mut self, meta: DefinitionMeta) {
        self.entries.insert(
            (meta.measure_id.clone(), meta.definition_version.clone()),
            meta,
        );
    }
}

impl DefinitionRegistry for InMemoryDefinitionRegistry {
    fn resolve_definition(
        &self,
        measure_id: &str,
        version: &str,
    ) -> Result<DefinitionMeta, SemanticGateError> {
        self.entries
            .get(&(measure_id.to_string(), version.to_string()))
            .cloned()
            .ok_or_else(|| SemanticGateError::RejectedDefinitionUncertified {
                measure_id: measure_id.to_string(),
                definition_version: version.to_string(),
            })
    }
}

/// Filtro determinístico aplicado pela camada semântica.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticFilter {
    pub field: String,
    pub op: String,
    pub value: String,
}

/// Recibo verificável de consulta semântica (sem o campo `standing` auto-reportado).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticEvidenceItem {
    pub measure_id: String,
    pub definition_version: String,
    pub definition_hash: Digest32,
    pub applied_filters: Vec<SemanticFilter>,
    pub value_json: String,
    pub sql_canonical: String,
    pub sql_hash: Digest32,
    pub lineage_hash: Digest32,
    pub lineage_available: bool,
    pub policy_hash: Digest32,
}

impl SemanticEvidenceItem {
    /// Serialização canônica para assinatura e `payload_digest`.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, SemanticGateError> {
        let value = serde_json::to_value(self)
            .map_err(|_| SemanticGateError::RejectedPayloadMismatch)?;
        Ok(encode_value(&value))
    }

    /// Bytes exatos assinados pela chave Ed25519 da camada semântica.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, SemanticGateError> {
        let body = self.canonical_bytes()?;
        let mut out = Vec::with_capacity(SEMANTIC_EVIDENCE_DOMAIN.len() + body.len());
        out.extend_from_slice(SEMANTIC_EVIDENCE_DOMAIN);
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Calcula SHA-256 determinístico de um texto UTF-8.
    pub fn sha256_bytes(input: &[u8]) -> Digest32 {
        let digest = Sha256::digest(input);
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&digest);
        Digest32(arr)
    }

    /// Verifica integridade estrutural fail-closed (digests não-nulos e campos obrigatórios).
    pub fn validate_shape(&self) -> Result<(), SemanticGateError> {
        if self.definition_hash == Digest32::ZERO {
            return Err(SemanticGateError::RejectedInvalidDigest("definition_hash"));
        }
        if self.sql_hash == Digest32::ZERO {
            return Err(SemanticGateError::RejectedInvalidDigest("sql_hash"));
        }
        if self.lineage_hash == Digest32::ZERO {
            return Err(SemanticGateError::RejectedInvalidDigest("lineage_hash"));
        }
        if self.policy_hash == Digest32::ZERO {
            return Err(SemanticGateError::RejectedInvalidDigest("policy_hash"));
        }
        let computed_sql = Self::sha256_bytes(self.sql_canonical.as_bytes());
        if self.sql_hash != computed_sql {
            return Err(SemanticGateError::RejectedSqlUnverifiable);
        }
        Ok(())
    }

    /// Deriva o standing epistêmico explicitamente: sem linhagem, nunca é `MEASURED`.
    #[must_use]
    pub fn derive_standing(&self) -> SemanticEvidenceStanding {
        if self.lineage_available {
            SemanticEvidenceStanding::Measured
        } else {
            SemanticEvidenceStanding::Reported
        }
    }

    /// Constrói o [`EvidenceEnvelope`] canônico com `policy_digest = Some(self.policy_hash)`.
    pub fn to_envelope(&self, subject: Digest32, causal_parents: Vec<Digest32>) -> Result<EvidenceEnvelope, SemanticGateError> {
        let payload_digest = Self::sha256_bytes(&self.canonical_bytes()?);
        let record_hash = Self::sha256_bytes(&[subject.0.as_slice(), payload_digest.0.as_slice()].concat());
        Ok(EvidenceEnvelope {
            record_hash,
            kind: SEMANTIC_MEASURE_RECEIPT_KIND.to_string(),
            subject,
            payload_digest,
            policy_digest: Some(self.policy_hash),
            causal_parents,
        })
    }
}

/// Pacote assinado devolvido pelo oráculo/MCP da camada semântica.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedSemanticReceipt {
    pub item: SemanticEvidenceItem,
    pub envelope: EvidenceEnvelope,
    /// Assinatura Ed25519 (64 bytes em hex) sobre `item.signing_bytes()`.
    pub semantic_layer_signature_hex: String,
}

/// Declaração determinística feita pelo claim do agente (sem embeddings).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticClaimAssertion {
    pub measure_id: String,
    pub asserted_definition_version: String,
}

/// Resultado aprovado pelo [`SemanticActionGate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedSemanticEvidence {
    pub standing: SemanticEvidenceStanding,
    pub record_hash: Digest32,
    pub definition_version: String,
    pub value_json: String,
}

/// Gate autoritativo on-line para evidência de camada semântica.
pub struct SemanticActionGate<'a> {
    verifying_key: &'a VerifyingKey,
    registry: &'a dyn DefinitionRegistry,
}

impl<'a> SemanticActionGate<'a> {
    pub fn new(verifying_key: &'a VerifyingKey, registry: &'a dyn DefinitionRegistry) -> Self {
        Self {
            verifying_key,
            registry,
        }
    }

    pub fn verify(
        &self,
        receipt: &SignedSemanticReceipt,
        claim: &SemanticClaimAssertion,
        current_policy_hash: Digest32,
    ) -> Result<ApprovedSemanticEvidence, SemanticGateError> {
        if current_policy_hash == Digest32::ZERO {
            return Err(SemanticGateError::RejectedInvalidDigest("current_policy_hash"));
        }
        if receipt.envelope.kind != SEMANTIC_MEASURE_RECEIPT_KIND {
            return Err(SemanticGateError::RejectedInvalidKind(
                receipt.envelope.kind.clone(),
            ));
        }

        // 1. Forma e digests (inclui Digest32::ZERO e hash do SQL canônico).
        receipt.item.validate_shape()?;

        // 2. Binding do envelope ao recibo.
        let expected_payload = SemanticEvidenceItem::sha256_bytes(&receipt.item.canonical_bytes()?);
        if receipt.envelope.payload_digest != expected_payload
            || receipt.envelope.policy_digest != Some(receipt.item.policy_hash)
        {
            return Err(SemanticGateError::RejectedPayloadMismatch);
        }

        // 3. Assinatura Ed25519 da camada semântica.
        let sig_bytes = hex::decode(&receipt.semantic_layer_signature_hex)
            .map_err(|_| SemanticGateError::RejectedInvalidSignature)?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| SemanticGateError::RejectedInvalidSignature)?;
        let signature = Signature::from_bytes(&sig_arr);
        let msg = receipt.item.signing_bytes()?;
        self.verifying_key
            .verify(&msg, &signature)
            .map_err(|_| SemanticGateError::RejectedInvalidSignature)?;

        // 4. Checagem explícita de frescor de política (nunca presumida pelo envelope).
        if receipt.envelope.policy_digest != Some(current_policy_hash) {
            return Err(SemanticGateError::RejectedPolicyStale);
        }

        // 5. Resolução no registry certificado (version -> definition_hash).
        let meta = self
            .registry
            .resolve_definition(&receipt.item.measure_id, &receipt.item.definition_version)?;
        if meta.definition_hash != receipt.item.definition_hash {
            return Err(SemanticGateError::RejectedDefinitionUncertified {
                measure_id: receipt.item.measure_id.clone(),
                definition_version: receipt.item.definition_version.clone(),
            });
        }

        // 6. Checagem determinística de drift de versão (G9c — sem embeddings).
        if claim.asserted_definition_version != receipt.item.definition_version {
            return Err(SemanticGateError::RejectedDefinitionVersionDrift {
                asserted: claim.asserted_definition_version.clone(),
                actual: receipt.item.definition_version.clone(),
            });
        }

        Ok(ApprovedSemanticEvidence {
            standing: receipt.item.derive_standing(),
            record_hash: receipt.envelope.record_hash,
            definition_version: receipt.item.definition_version.clone(),
            value_json: receipt.item.value_json.clone(),
        })
    }
}
