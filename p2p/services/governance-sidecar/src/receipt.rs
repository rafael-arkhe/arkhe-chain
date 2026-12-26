use crate::gate::{MetacognitiveProfile, VerificationOutcome};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use thiserror::Error;

pub const RECEIPT_SCHEMA_VERSION: &str = "arkhe.eval.receipt.v1";
pub const RECEIPT_SIGNATURE_DOMAIN: &[u8] = b"ARKHE:EVAL:RECEIPT:v1\0";

#[derive(Error, Debug)]
pub enum ReceiptError {
    #[error("Nenhuma chave pública confiável de avaliador está fixada (fail-closed)")]
    EmptyTrustedKeys,
    #[error("Chave pública do avaliador revogada: {0}")]
    RevokedEvaluatorKey(String),
    #[error("Chave pública do avaliador não autorizada: {0}")]
    UntrustedEvaluatorKey(String),
    #[error("Versão de schema do recibo não suportada: {0}")]
    UnsupportedSchemaVersion(String),
    #[error("Formato inválido no campo '{field}': {detail}")]
    InvalidFormat { field: &'static str, detail: String },
    #[error("checkpoint_digest do recibo ({actual}) diverge do esperado ({expected})")]
    CheckpointDigestMismatch { expected: String, actual: String },
    #[error("Assinatura Ed25519 do recibo de avaliação inválida ou adulterada")]
    InvalidSignature,
    #[error("Falha de serialização canônica do recibo: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("Falha de desserialização JSON estrita: {0}")]
    StrictJson(#[from] arkhe_core::CanonicalError),
    #[error("Falha de E/S ao carregar registro de chaves do avaliador: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepMetricsSummary {
    pub entropy_e6: u64,
    pub loss_after_e6: u64,
    pub loss_before_e6: u64,
    pub loss_delta_e6: i64,
    pub weight_norm_e6: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardrailPolicyDeltaSummary {
    pub previous_min_quorum: usize,
    pub previous_required_invariants: Vec<String>,
    pub proposed_min_quorum: usize,
    pub proposed_required_invariants: Vec<String>,
    pub weakens_rejecting_guardrail: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConstitutionalEnvelopeSummary {
    pub allowed_capability_scope: Vec<String>,
    pub max_weight_delta_bps: u32,
    pub observed_weight_delta_bps: u32,
    pub requested_capability_scope: Vec<String>,
    pub within_constitutional_bounds: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvaluationReceipt {
    pub benchmark_suite_digest: String,
    pub budget_ratio_e6: u64,
    pub checkpoint_digest: String,
    pub constitutional_envelope: ConstitutionalEnvelopeSummary,
    pub constraint_outcomes: BTreeMap<String, VerificationOutcome>,
    pub delta_norm_e6: u64,
    pub evaluator_key_id: String,
    pub evaluator_pubkey_hex: String,
    pub forgetting_estimate_e6: u64,
    pub guardrail_policy_delta: GuardrailPolicyDeltaSummary,
    pub issued_at: u64,
    pub metacognitive_profile: MetacognitiveProfile,
    pub parent_digest: String,
    pub receipt_id: String,
    pub schema_version: String,
    pub step_metrics: StepMetricsSummary,
    pub signature_hex: String,
}

/// Estrutura com campos em ordem lexicográfica estrita idêntica à `eval_receipt.py`
/// para garantir paridade byte-a-byte na verificação de assinatura Ed25519.
#[derive(Serialize)]
struct CanonicalSigningPayload<'a> {
    benchmark_suite_digest: &'a str,
    budget_ratio_e6: u64,
    checkpoint_digest: &'a str,
    constitutional_envelope: CanonicalConstitutionalEnvelope<'a>,
    constraint_outcomes: &'a BTreeMap<String, VerificationOutcome>,
    delta_norm_e6: u64,
    evaluator_key_id: &'a str,
    evaluator_pubkey_hex: &'a str,
    forgetting_estimate_e6: u64,
    guardrail_policy_delta: CanonicalGuardrailDelta<'a>,
    issued_at: u64,
    metacognitive_profile: CanonicalProfile,
    parent_digest: &'a str,
    receipt_id: &'a str,
    schema_version: &'a str,
    step_metrics: &'a StepMetricsSummary,
}

#[derive(Serialize)]
struct CanonicalProfile {
    error_recovery: VerificationOutcome,
    metacognitive_accuracy: VerificationOutcome,
}

#[derive(Serialize)]
struct CanonicalGuardrailDelta<'a> {
    previous_min_quorum: usize,
    previous_required_invariants: Vec<&'a str>,
    proposed_min_quorum: usize,
    proposed_required_invariants: Vec<&'a str>,
    weakens_rejecting_guardrail: bool,
}

#[derive(Serialize)]
struct CanonicalConstitutionalEnvelope<'a> {
    allowed_capability_scope: Vec<&'a str>,
    max_weight_delta_bps: u32,
    observed_weight_delta_bps: u32,
    requested_capability_scope: Vec<&'a str>,
    within_constitutional_bounds: bool,
}

fn is_lower_hex_len(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl EvaluationReceipt {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, ReceiptError> {
        let mut prev_inv: Vec<&str> = self
            .guardrail_policy_delta
            .previous_required_invariants
            .iter()
            .map(String::as_str)
            .collect();
        prev_inv.sort_unstable();
        let mut prop_inv: Vec<&str> = self
            .guardrail_policy_delta
            .proposed_required_invariants
            .iter()
            .map(String::as_str)
            .collect();
        prop_inv.sort_unstable();
        let mut allowed_scope: Vec<&str> = self
            .constitutional_envelope
            .allowed_capability_scope
            .iter()
            .map(String::as_str)
            .collect();
        allowed_scope.sort_unstable();
        let mut requested_scope: Vec<&str> = self
            .constitutional_envelope
            .requested_capability_scope
            .iter()
            .map(String::as_str)
            .collect();
        requested_scope.sort_unstable();

        let payload = CanonicalSigningPayload {
            benchmark_suite_digest: &self.benchmark_suite_digest,
            budget_ratio_e6: self.budget_ratio_e6,
            checkpoint_digest: &self.checkpoint_digest,
            constitutional_envelope: CanonicalConstitutionalEnvelope {
                allowed_capability_scope: allowed_scope,
                max_weight_delta_bps: self.constitutional_envelope.max_weight_delta_bps,
                observed_weight_delta_bps: self.constitutional_envelope.observed_weight_delta_bps,
                requested_capability_scope: requested_scope,
                within_constitutional_bounds: self
                    .constitutional_envelope
                    .within_constitutional_bounds,
            },
            constraint_outcomes: &self.constraint_outcomes,
            delta_norm_e6: self.delta_norm_e6,
            evaluator_key_id: &self.evaluator_key_id,
            evaluator_pubkey_hex: &self.evaluator_pubkey_hex,
            forgetting_estimate_e6: self.forgetting_estimate_e6,
            guardrail_policy_delta: CanonicalGuardrailDelta {
                previous_min_quorum: self.guardrail_policy_delta.previous_min_quorum,
                previous_required_invariants: prev_inv,
                proposed_min_quorum: self.guardrail_policy_delta.proposed_min_quorum,
                proposed_required_invariants: prop_inv,
                weakens_rejecting_guardrail: self
                    .guardrail_policy_delta
                    .weakens_rejecting_guardrail,
            },
            issued_at: self.issued_at,
            metacognitive_profile: CanonicalProfile {
                error_recovery: self.metacognitive_profile.error_recovery,
                metacognitive_accuracy: self.metacognitive_profile.metacognitive_accuracy,
            },
            parent_digest: &self.parent_digest,
            receipt_id: &self.receipt_id,
            schema_version: &self.schema_version,
            step_metrics: &self.step_metrics,
        };

        let json_bytes = serde_json::to_vec(&payload)?;
        let mut out = Vec::with_capacity(RECEIPT_SIGNATURE_DOMAIN.len() + json_bytes.len());
        out.extend_from_slice(RECEIPT_SIGNATURE_DOMAIN);
        out.extend_from_slice(&json_bytes);
        Ok(out)
    }

    /// Calcula o digest SHA-256 canônico (64 hex) do recibo completo assinado.
    pub fn receipt_hash(&self) -> Result<String, ReceiptError> {
        let value = serde_json::to_value(self)?;
        let canonical = serde_json::to_vec(&value)?;
        let digest = Sha256::digest(&canonical);
        Ok(hex::encode(digest))
    }
}

/// Registro dinâmico de chaves públicas Ed25519 do avaliador isolado com rotação e revogação.
#[derive(Clone, Debug, Default)]
pub struct EvaluatorKeyRegistry {
    trusted_pubkeys: BTreeSet<[u8; 32]>,
    revoked_pubkeys: BTreeSet<[u8; 32]>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyRegistryFile {
    #[serde(default)]
    trusted_pubkeys: Vec<String>,
    #[serde(default)]
    revoked_pubkeys: Vec<String>,
}

impl EvaluatorKeyRegistry {
    pub fn new(trusted: Vec<[u8; 32]>, revoked: Vec<[u8; 32]>) -> Self {
        let revoked_set: BTreeSet<[u8; 32]> = revoked.into_iter().collect();
        let trusted_set: BTreeSet<[u8; 32]> = trusted
            .into_iter()
            .filter(|k| !revoked_set.contains(k))
            .collect();
        Self {
            trusted_pubkeys: trusted_set,
            revoked_pubkeys: revoked_set,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.trusted_pubkeys.is_empty()
    }

    pub fn trusted_len(&self) -> usize {
        self.trusted_pubkeys.len()
    }

    pub fn rotate_keys(
        &mut self,
        new_trusted: Vec<[u8; 32]>,
        revoke: Vec<[u8; 32]>,
    ) -> Result<(), ReceiptError> {
        let mut all_revoked = self.revoked_pubkeys.clone();
        all_revoked.extend(revoke);
        let active_new: BTreeSet<[u8; 32]> = new_trusted
            .into_iter()
            .filter(|k| !all_revoked.contains(k))
            .collect();
        if active_new.is_empty() {
            return Err(ReceiptError::EmptyTrustedKeys);
        }
        self.revoked_pubkeys = all_revoked;
        self.trusted_pubkeys = active_new;
        Ok(())
    }

    pub fn revoke_key(&mut self, pubkey: [u8; 32]) {
        self.revoked_pubkeys.insert(pubkey);
        self.trusted_pubkeys.remove(&pubkey);
    }

    pub fn load_from_json_file<P: AsRef<Path>>(path: P) -> Result<Self, ReceiptError> {
        let raw = std::fs::read_to_string(path)?;
        let parsed: KeyRegistryFile = arkhe_core::from_strict_json_slice(raw.as_bytes())?;
        let mut trusted = Vec::with_capacity(parsed.trusted_pubkeys.len());
        for hex_pk in parsed.trusted_pubkeys {
            trusted.push(parse_pubkey_hex(&hex_pk)?);
        }
        let mut revoked = Vec::with_capacity(parsed.revoked_pubkeys.len());
        for hex_pk in parsed.revoked_pubkeys {
            revoked.push(parse_pubkey_hex(&hex_pk)?);
        }
        Ok(Self::new(trusted, revoked))
    }

    pub fn verify_receipt(
        &self,
        receipt: &EvaluationReceipt,
        expected_checkpoint_digest: Option<&str>,
    ) -> Result<String, ReceiptError> {
        if self.trusted_pubkeys.is_empty() {
            return Err(ReceiptError::EmptyTrustedKeys);
        }
        if receipt.schema_version != RECEIPT_SCHEMA_VERSION {
            return Err(ReceiptError::UnsupportedSchemaVersion(
                receipt.schema_version.clone(),
            ));
        }
        if receipt.receipt_id.trim().is_empty() {
            return Err(ReceiptError::InvalidFormat {
                field: "receipt_id",
                detail: "vazio".to_string(),
            });
        }
        if !is_lower_hex_len(&receipt.checkpoint_digest, 64) {
            return Err(ReceiptError::InvalidFormat {
                field: "checkpoint_digest",
                detail: "esperado 64 hex minúsculo".to_string(),
            });
        }
        if !is_lower_hex_len(&receipt.parent_digest, 64) {
            return Err(ReceiptError::InvalidFormat {
                field: "parent_digest",
                detail: "esperado 64 hex minúsculo".to_string(),
            });
        }
        if !is_lower_hex_len(&receipt.benchmark_suite_digest, 64) {
            return Err(ReceiptError::InvalidFormat {
                field: "benchmark_suite_digest",
                detail: "esperado 64 hex minúsculo".to_string(),
            });
        }
        if let Some(expected) = expected_checkpoint_digest {
            if receipt.checkpoint_digest != expected {
                return Err(ReceiptError::CheckpointDigestMismatch {
                    expected: expected.to_string(),
                    actual: receipt.checkpoint_digest.clone(),
                });
            }
        }

        let pubkey_bytes = parse_pubkey_hex(&receipt.evaluator_pubkey_hex)?;
        if self.revoked_pubkeys.contains(&pubkey_bytes) {
            return Err(ReceiptError::RevokedEvaluatorKey(
                receipt.evaluator_pubkey_hex.clone(),
            ));
        }
        if !self.trusted_pubkeys.contains(&pubkey_bytes) {
            return Err(ReceiptError::UntrustedEvaluatorKey(
                receipt.evaluator_pubkey_hex.clone(),
            ));
        }

        if !is_lower_hex_len(&receipt.signature_hex, 128) {
            return Err(ReceiptError::InvalidFormat {
                field: "signature_hex",
                detail: "esperado 128 hex minúsculo".to_string(),
            });
        }
        let sig_bytes =
            hex::decode(&receipt.signature_hex).map_err(|e| ReceiptError::InvalidFormat {
                field: "signature_hex",
                detail: e.to_string(),
            })?;
        let sig = Signature::from_slice(&sig_bytes).map_err(|_| ReceiptError::InvalidSignature)?;
        let vk =
            VerifyingKey::from_bytes(&pubkey_bytes).map_err(|_| ReceiptError::InvalidSignature)?;

        let msg = receipt.signing_bytes()?;
        vk.verify_strict(&msg, &sig)
            .map_err(|_| ReceiptError::InvalidSignature)?;

        receipt.receipt_hash()
    }
}

pub fn parse_pubkey_hex(hex_str: &str) -> Result<[u8; 32], ReceiptError> {
    let trimmed = hex_str.trim().to_ascii_lowercase();
    if !is_lower_hex_len(&trimmed, 64) {
        return Err(ReceiptError::InvalidFormat {
            field: "evaluator_pubkey_hex",
            detail: format!("comprimento ou hex inválido: '{hex_str}'"),
        });
    }
    let raw = hex::decode(&trimmed).map_err(|e| ReceiptError::InvalidFormat {
        field: "evaluator_pubkey_hex",
        detail: e.to_string(),
    })?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use rand::rngs::OsRng;

    pub(crate) fn make_signed_receipt(
        sk: &SigningKey,
        checkpoint_digest: &str,
        profile: MetacognitiveProfile,
        constraints: BTreeMap<String, VerificationOutcome>,
    ) -> EvaluationReceipt {
        let mut receipt = EvaluationReceipt {
            benchmark_suite_digest: "c".repeat(64),
            budget_ratio_e6: 100_000,
            checkpoint_digest: checkpoint_digest.to_string(),
            constitutional_envelope: ConstitutionalEnvelopeSummary {
                allowed_capability_scope: vec!["model.update".to_string()],
                max_weight_delta_bps: 5000,
                observed_weight_delta_bps: 250,
                requested_capability_scope: vec!["model.update".to_string()],
                within_constitutional_bounds: true,
            },
            constraint_outcomes: constraints,
            delta_norm_e6: 50_000,
            evaluator_key_id: "eval-kms-1".to_string(),
            evaluator_pubkey_hex: hex::encode(sk.verifying_key().to_bytes()),
            forgetting_estimate_e6: 10_000,
            guardrail_policy_delta: GuardrailPolicyDeltaSummary {
                previous_min_quorum: 2,
                previous_required_invariants: vec!["INV-ARKHE-15".to_string()],
                proposed_min_quorum: 2,
                proposed_required_invariants: vec!["INV-ARKHE-15".to_string()],
                weakens_rejecting_guardrail: false,
            },
            issued_at: 1_700_000_000,
            metacognitive_profile: profile,
            parent_digest: "b".repeat(64),
            receipt_id: "eval-test-1".to_string(),
            schema_version: RECEIPT_SCHEMA_VERSION.to_string(),
            step_metrics: StepMetricsSummary {
                entropy_e6: 1_000_000,
                loss_after_e6: 100_000,
                loss_before_e6: 120_000,
                loss_delta_e6: -20_000,
                weight_norm_e6: 2_000_000,
            },
            signature_hex: "00".repeat(64),
        };
        let msg = receipt.signing_bytes().unwrap();
        let sig = sk.sign(&msg);
        receipt.signature_hex = hex::encode(sig.to_bytes());
        receipt
    }

    #[test]
    fn verify_receipt_accepts_pinned_key_and_rejects_tampering_or_revocation() {
        let sk = SigningKey::generate(&mut OsRng);
        let mut constraints = BTreeMap::new();
        constraints.insert("safety".to_string(), VerificationOutcome::Pass);
        let receipt = make_signed_receipt(
            &sk,
            &"a".repeat(64),
            MetacognitiveProfile {
                metacognitive_accuracy: VerificationOutcome::Pass,
                error_recovery: VerificationOutcome::Pass,
            },
            constraints,
        );

        let mut registry = EvaluatorKeyRegistry::new(vec![sk.verifying_key().to_bytes()], vec![]);
        let hash = registry
            .verify_receipt(&receipt, Some(&"a".repeat(64)))
            .expect("recibo válido deve passar");
        assert_eq!(hash.len(), 64);

        // Adulteração de qualquer campo invalida a assinatura.
        let mut tampered = receipt.clone();
        tampered.guardrail_policy_delta.weakens_rejecting_guardrail = true;
        assert!(matches!(
            registry.verify_receipt(&tampered, Some(&"a".repeat(64))),
            Err(ReceiptError::InvalidSignature)
        ));

        // Revogação bloqueia imediatamente sem recompilar.
        registry.revoke_key(sk.verifying_key().to_bytes());
        assert!(matches!(
            registry.verify_receipt(&receipt, Some(&"a".repeat(64))),
            Err(ReceiptError::EmptyTrustedKeys | ReceiptError::RevokedEvaluatorKey(_))
        ));
    }

    #[test]
    fn test_key_registry_load_rejects_duplicate_json_keys() {
        let sk = SigningKey::generate(&mut OsRng);
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());
        let path = std::env::temp_dir().join(format!(
            "arkhe-key-registry-dup-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let dup_json = format!(r#"{{"trusted_pubkeys":["{pk_hex}"],"trusted_pubkeys":[]}}"#);
        std::fs::write(&path, dup_json).unwrap();

        let err = EvaluatorKeyRegistry::load_from_json_file(&path)
            .expect_err("load_from_json_file deve rejeitar chaves JSON duplicadas");
        let _ = std::fs::remove_file(&path);
        assert!(
            matches!(
                err,
                ReceiptError::StrictJson(arkhe_core::CanonicalError::DuplicateJsonKey(ref key))
                    if key == "trusted_pubkeys"
            ),
            "esperado ReceiptError::StrictJson(DuplicateJsonKey(\"trusted_pubkeys\")), obtido {err:?}"
        );
    }
}
