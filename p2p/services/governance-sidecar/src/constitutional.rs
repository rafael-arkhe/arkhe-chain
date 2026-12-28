//! Verificador constitucional de atualizações RSI integrado à autoridade Rust.
//!
//! Implementa o mesmo algoritmo canônico de `arkhe-constitutional-enforcement::rsi::RsiMitigations`
//! (`arkhe:rsi:update:v2`), garantindo que `GuardrailPolicyDelta` e `ConstitutionalEnvelope`
//! façam parte do `update_hash` assinado pelos verificadores autorizados.

use arkhe_governance_journal::{GovernanceReplayJournal, ReplayJournalError};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub const MAX_EPOCH_WINDOW: u64 = 2;
pub const MIN_CONSTITUTIONAL_QUORUM: usize = 2;

/// Armazenamento durável de proteção contra replay de evidências constitucionais (`INV-ARKHE-07`).
pub trait ConstitutionalReplayStore {
    /// Remove entradas com `epoch < min_epoch`, verifica ausência de replay e registra
    /// atomicamente todos os digests aprovados. Qualquer falha de persistência deve
    /// retornar erro para impor rejeição fail-closed.
    fn check_and_record_constitutional_evidence(
        &mut self,
        evidences: &[([u8; 32], u64)],
        min_epoch: u64,
        recorded_at: u64,
    ) -> Result<(), String>;
}

impl ConstitutionalReplayStore for GovernanceReplayJournal {
    fn check_and_record_constitutional_evidence(
        &mut self,
        evidences: &[([u8; 32], u64)],
        min_epoch: u64,
        recorded_at: u64,
    ) -> Result<(), String> {
        GovernanceReplayJournal::check_and_record_constitutional_evidence(
            self,
            evidences,
            min_epoch,
            recorded_at,
        )
        .map_err(|err| match err {
            ReplayJournalError::DuplicateConstitutionalEvidence(_) => {
                "INV-ARKHE-07 violado: replay de evidência constitucional".to_string()
            }
            other => format!("Falha fail-closed no diário de replay constitucional: {other}"),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardrailPolicyDelta {
    pub previous_required_invariants: BTreeSet<String>,
    pub proposed_required_invariants: BTreeSet<String>,
    pub previous_min_quorum: usize,
    pub proposed_min_quorum: usize,
    pub weakens_rejecting_guardrail: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConstitutionalEnvelope {
    pub max_weight_delta_bps: u32,
    pub observed_weight_delta_bps: u32,
    pub allowed_capability_scope: BTreeSet<String>,
    pub requested_capability_scope: BTreeSet<String>,
    pub within_constitutional_bounds: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConstitutionalValidationEvidence {
    pub update_hash: [u8; 32],
    pub report_hash: [u8; 32],
    pub verifier_signature: Vec<u8>,
    pub verifier_public_key: [u8; 32],
    pub epoch: u64,
    pub approved: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConstitutionalUpdatePackage {
    pub changes_weights: bool,
    pub changes_constitution: bool,
    pub description: String,
    pub package_hash: [u8; 32],
    pub package_bytes: Vec<u8>,
    pub evidences: Vec<ConstitutionalValidationEvidence>,
    pub guardrail_delta: GuardrailPolicyDelta,
    pub envelope: ConstitutionalEnvelope,
}

pub struct ConstitutionalVerifier {
    current_epoch: u64,
    constitutional_quorum: usize,
    authorized_verifiers: Vec<VerifyingKey>,
}

impl ConstitutionalVerifier {
    pub fn new(
        current_epoch: u64,
        constitutional_quorum: usize,
        authorized_verifier_keys: &[[u8; 32]],
    ) -> Result<Self, String> {
        let mut authorized_verifiers = Vec::with_capacity(authorized_verifier_keys.len());
        for raw in authorized_verifier_keys {
            let vk = VerifyingKey::from_bytes(raw)
                .map_err(|e| format!("Chave de verificador constitucional inválida: {e}"))?;
            authorized_verifiers.push(vk);
        }
        Ok(Self {
            current_epoch,
            constitutional_quorum: constitutional_quorum.max(MIN_CONSTITUTIONAL_QUORUM),
            authorized_verifiers,
        })
    }

    fn hash_guardrail_delta(hasher: &mut Sha256, delta: &GuardrailPolicyDelta) {
        hasher.update((delta.previous_required_invariants.len() as u64).to_le_bytes());
        for inv in &delta.previous_required_invariants {
            hasher.update((inv.len() as u64).to_le_bytes());
            hasher.update(inv.as_bytes());
        }
        hasher.update((delta.proposed_required_invariants.len() as u64).to_le_bytes());
        for inv in &delta.proposed_required_invariants {
            hasher.update((inv.len() as u64).to_le_bytes());
            hasher.update(inv.as_bytes());
        }
        hasher.update((delta.previous_min_quorum as u64).to_le_bytes());
        hasher.update((delta.proposed_min_quorum as u64).to_le_bytes());
        hasher.update([u8::from(delta.weakens_rejecting_guardrail)]);
    }

    fn hash_constitutional_envelope(hasher: &mut Sha256, envelope: &ConstitutionalEnvelope) {
        hasher.update(envelope.max_weight_delta_bps.to_le_bytes());
        hasher.update(envelope.observed_weight_delta_bps.to_le_bytes());
        hasher.update((envelope.allowed_capability_scope.len() as u64).to_le_bytes());
        for cap in &envelope.allowed_capability_scope {
            hasher.update((cap.len() as u64).to_le_bytes());
            hasher.update(cap.as_bytes());
        }
        hasher.update((envelope.requested_capability_scope.len() as u64).to_le_bytes());
        for cap in &envelope.requested_capability_scope {
            hasher.update((cap.len() as u64).to_le_bytes());
            hasher.update(cap.as_bytes());
        }
        hasher.update([u8::from(envelope.within_constitutional_bounds)]);
    }

    /// Calcula o digest SHA-256 canônico da atualização incluindo `guardrail_delta` e `envelope`.
    pub fn hash_update(package: &ConstitutionalUpdatePackage) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"arkhe:rsi:update:v2");
        hasher.update([u8::from(package.changes_weights)]);
        hasher.update([u8::from(package.changes_constitution)]);
        let desc = package.description.as_bytes();
        hasher.update((desc.len() as u64).to_le_bytes());
        hasher.update(desc);
        hasher.update(package.package_hash);
        Self::hash_guardrail_delta(&mut hasher, &package.guardrail_delta);
        Self::hash_constitutional_envelope(&mut hasher, &package.envelope);
        hasher.finalize().into()
    }

    pub fn evidence_digest(ev: &ConstitutionalValidationEvidence) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"arkhe:rsi:evidence:v1");
        hasher.update(ev.update_hash);
        hasher.update(ev.report_hash);
        hasher.update(ev.verifier_public_key);
        hasher.update(&ev.verifier_signature);
        hasher.update(ev.epoch.to_le_bytes());
        hasher.update([u8::from(ev.approved)]);
        hasher.finalize().into()
    }

    pub fn verify_guardrail_non_weakening(delta: &GuardrailPolicyDelta) -> bool {
        if delta.weakens_rejecting_guardrail {
            return false;
        }
        if !delta
            .previous_required_invariants
            .is_subset(&delta.proposed_required_invariants)
        {
            return false;
        }
        if delta.proposed_min_quorum < delta.previous_min_quorum
            || delta.proposed_min_quorum < MIN_CONSTITUTIONAL_QUORUM
        {
            return false;
        }
        true
    }

    pub fn verify_constitutional_envelope(envelope: &ConstitutionalEnvelope) -> bool {
        if !envelope.within_constitutional_bounds {
            return false;
        }
        if envelope.observed_weight_delta_bps > envelope.max_weight_delta_bps {
            return false;
        }
        if !envelope
            .requested_capability_scope
            .is_subset(&envelope.allowed_capability_scope)
        {
            return false;
        }
        true
    }

    pub fn verify_package<S: ConstitutionalReplayStore + ?Sized>(
        &mut self,
        package: &ConstitutionalUpdatePackage,
        replay_store: &mut S,
        recorded_at: u64,
    ) -> Result<[u8; 32], String> {
        if !Self::verify_guardrail_non_weakening(&package.guardrail_delta) {
            return Err("INV-ARKHE-15 violado: tentativa de enfraquecer guardrails".to_string());
        }
        if !Self::verify_constitutional_envelope(&package.envelope) {
            return Err("INV-ARKHE-17 violado: fora do envelope constitucional".to_string());
        }

        let mut pkg_hasher = Sha256::new();
        pkg_hasher.update(&package.package_bytes);
        let computed_pkg: [u8; 32] = pkg_hasher.finalize().into();
        if computed_pkg != package.package_hash {
            return Err("INV-ARKHE-09 violado: package_hash diverge de package_bytes".to_string());
        }

        if package.evidences.is_empty() || self.authorized_verifiers.is_empty() {
            return Err(
                "Evidências ou verificadores constitucionais autorizados ausentes".to_string(),
            );
        }

        let min_epoch = self.current_epoch.saturating_sub(MAX_EPOCH_WINDOW);

        let required_quorum = if package.changes_constitution {
            self.constitutional_quorum.max(MIN_CONSTITUTIONAL_QUORUM)
        } else {
            1
        };

        let expected_update_hash = Self::hash_update(package);
        let mut seen_verifiers = BTreeSet::new();
        let mut pending_digests = Vec::with_capacity(package.evidences.len());

        for ev in &package.evidences {
            if ev.update_hash != expected_update_hash {
                return Err(
                    "update_hash da evidência diverge do pacote (guardrail_delta ou envelope adulterado)"
                        .to_string(),
                );
            }
            if !ev.approved {
                return Err("Evidência constitucional não aprovada".to_string());
            }
            if ev.epoch > self.current_epoch
                || self.current_epoch.saturating_sub(ev.epoch) > MAX_EPOCH_WINDOW
            {
                return Err("INV-ARKHE-10 violado: época da evidência fora da janela".to_string());
            }
            let vk = VerifyingKey::from_bytes(&ev.verifier_public_key)
                .map_err(|_| "Chave pública do verificador malformada".to_string())?;
            if !self.authorized_verifiers.contains(&vk) {
                return Err("INV-ARKHE-14 violado: verificador não autorizado".to_string());
            }
            if !seen_verifiers.insert(ev.verifier_public_key) {
                return Err("INV-ARKHE-14 violado: assinatura duplicada de verificador".to_string());
            }
            let digest = Self::evidence_digest(ev);
            let sig_arr: [u8; 64] = ev
                .verifier_signature
                .as_slice()
                .try_into()
                .map_err(|_| "Assinatura Ed25519 malformada na evidência".to_string())?;
            let sig = Signature::from_bytes(&sig_arr);
            let mut msg = Vec::with_capacity(32 + 32 + 8 + 1);
            msg.extend_from_slice(&ev.update_hash);
            msg.extend_from_slice(&ev.report_hash);
            msg.extend_from_slice(&ev.epoch.to_le_bytes());
            msg.push(u8::from(ev.approved));
            vk.verify_strict(&msg, &sig).map_err(|_| {
                "Assinatura Ed25519 inválida na evidência constitucional".to_string()
            })?;

            pending_digests.push((digest, ev.epoch));
        }

        if seen_verifiers.len() < required_quorum {
            return Err(format!(
                "Quórum constitucional insuficiente: requer {required_quorum}, obtido {}",
                seen_verifiers.len()
            ));
        }

        replay_store.check_and_record_constitutional_evidence(
            &pending_digests,
            min_epoch,
            recorded_at,
        )?;

        Ok(expected_update_hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    struct FailingReplayStore;

    impl ConstitutionalReplayStore for FailingReplayStore {
        fn check_and_record_constitutional_evidence(
            &mut self,
            _evidences: &[([u8; 32], u64)],
            _min_epoch: u64,
            _recorded_at: u64,
        ) -> Result<(), String> {
            Err("Falha simulada de persistência SQLite WAL".to_string())
        }
    }

    #[test]
    fn test_verify_package_fails_closed_on_replay_store_error() {
        let sk1 = SigningKey::from_bytes(&[0x51u8; 32]);
        let sk2 = SigningKey::from_bytes(&[0x52u8; 32]);
        let mut verifier = ConstitutionalVerifier::new(
            1,
            2,
            &[
                sk1.verifying_key().to_bytes(),
                sk2.verifying_key().to_bytes(),
            ],
        )
        .unwrap();

        let mut invs = BTreeSet::new();
        invs.insert("INV-ARKHE-14".to_string());
        let mut caps = BTreeSet::new();
        caps.insert("lifelong_projector.encoder".to_string());
        let pkg_bytes = b"fail-closed-persistence-check".to_vec();
        let pkg_hash: [u8; 32] = Sha256::digest(&pkg_bytes).into();

        let mut pkg = ConstitutionalUpdatePackage {
            changes_weights: true,
            changes_constitution: false,
            description: "Teste fail-closed em erro de WAL".to_string(),
            package_hash: pkg_hash,
            package_bytes: pkg_bytes,
            evidences: Vec::new(),
            guardrail_delta: GuardrailPolicyDelta {
                previous_required_invariants: invs.clone(),
                proposed_required_invariants: invs,
                previous_min_quorum: 2,
                proposed_min_quorum: 2,
                weakens_rejecting_guardrail: false,
            },
            envelope: ConstitutionalEnvelope {
                max_weight_delta_bps: 500,
                observed_weight_delta_bps: 100,
                allowed_capability_scope: caps.clone(),
                requested_capability_scope: caps,
                within_constitutional_bounds: true,
            },
        };
        let update_hash = ConstitutionalVerifier::hash_update(&pkg);
        let report_hash: [u8; 32] = Sha256::digest(b"report-fail-closed").into();
        let mut msg = Vec::with_capacity(73);
        msg.extend_from_slice(&update_hash);
        msg.extend_from_slice(&report_hash);
        msg.extend_from_slice(&1u64.to_le_bytes());
        msg.push(1u8);
        pkg.evidences = vec![ConstitutionalValidationEvidence {
            update_hash,
            report_hash,
            verifier_signature: sk1.sign(&msg).to_bytes().to_vec(),
            verifier_public_key: sk1.verifying_key().to_bytes(),
            epoch: 1,
            approved: true,
        }];

        let mut failing_store = FailingReplayStore;
        let err = verifier
            .verify_package(&pkg, &mut failing_store, 1_770_000_000)
            .unwrap_err();
        assert!(err.contains("Falha simulada de persistência SQLite WAL"));
    }

    #[test]
    fn test_constitutional_structs_deny_unknown_fields() {
        let mut invs = BTreeSet::new();
        invs.insert("INV-ARKHE-14".to_string());
        let delta = GuardrailPolicyDelta {
            previous_required_invariants: invs.clone(),
            proposed_required_invariants: invs,
            previous_min_quorum: 2,
            proposed_min_quorum: 2,
            weakens_rejecting_guardrail: false,
        };
        let mut delta_val = serde_json::to_value(&delta).unwrap();
        delta_val
            .as_object_mut()
            .unwrap()
            .insert("unknown_delta_field".to_string(), serde_json::json!(1));
        assert!(
            serde_json::from_value::<GuardrailPolicyDelta>(delta_val).is_err(),
            "GuardrailPolicyDelta deve rejeitar campos desconhecidos"
        );

        let mut caps = BTreeSet::new();
        caps.insert("lifelong_projector.encoder".to_string());
        let envelope = ConstitutionalEnvelope {
            max_weight_delta_bps: 500,
            observed_weight_delta_bps: 100,
            allowed_capability_scope: caps.clone(),
            requested_capability_scope: caps,
            within_constitutional_bounds: true,
        };
        let mut env_val = serde_json::to_value(&envelope).unwrap();
        env_val.as_object_mut().unwrap().insert(
            "unknown_envelope_field".to_string(),
            serde_json::json!(true),
        );
        assert!(
            serde_json::from_value::<ConstitutionalEnvelope>(env_val).is_err(),
            "ConstitutionalEnvelope deve rejeitar campos desconhecidos"
        );

        let evidence = ConstitutionalValidationEvidence {
            update_hash: [0x11; 32],
            report_hash: [0x22; 32],
            verifier_signature: vec![0x33; 64],
            verifier_public_key: [0x44; 32],
            epoch: 1,
            approved: true,
        };
        let mut ev_val = serde_json::to_value(&evidence).unwrap();
        ev_val
            .as_object_mut()
            .unwrap()
            .insert("unknown_evidence_field".to_string(), serde_json::json!("x"));
        assert!(
            serde_json::from_value::<ConstitutionalValidationEvidence>(ev_val).is_err(),
            "ConstitutionalValidationEvidence deve rejeitar campos desconhecidos"
        );

        let pkg = ConstitutionalUpdatePackage {
            changes_weights: true,
            changes_constitution: false,
            description: "teste contrato estrito".to_string(),
            package_hash: [0x55; 32],
            package_bytes: vec![1, 2, 3],
            evidences: vec![evidence],
            guardrail_delta: delta,
            envelope,
        };
        let mut pkg_val = serde_json::to_value(&pkg).unwrap();
        pkg_val
            .as_object_mut()
            .unwrap()
            .insert("unknown_package_field".to_string(), serde_json::json!(42));
        assert!(
            serde_json::from_value::<ConstitutionalUpdatePackage>(pkg_val).is_err(),
            "ConstitutionalUpdatePackage deve rejeitar campos desconhecidos"
        );
    }
}
