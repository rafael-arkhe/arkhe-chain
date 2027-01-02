//! AKG-POLICY-0001 v0.1 — signed policy bundles and the deployment trust store.
//!
//! A `PolicyBinding` cites a policy by digest, but a digest alone cannot say
//! *which* policy version a deployment approved, or *who* approved it. This
//! module is that statement: a `SignedPolicyBundle` is a versioned policy
//! payload plus issuer metadata, signed with Ed25519 over its canonical
//! unsigned bytes.
//!
//! Runtime trust NEVER comes from the bundle. The verifying key is resolved
//! from a deployment-configured `TrustStore` (`key_id → VerifyingKey`), the
//! hlinor-registry doctrine ported to Rust: a bundle that ships its own trust
//! material verifies nothing. `SignaturePolicy::Required` is the production
//! posture — an empty trust store is a configuration error, not a pass.
//!
//! Rollback is refused twice: `version` must not be lower than the
//! deployment's `current_version`, and never lower than the bundle's own
//! `min_version` floor, so a retired policy cannot be reinstated by
//! re-presenting an old, still-validly-signed bundle.
//!
//! Signatures are checked with `verify_strict`, which also refuses small-order
//! (torsion) public keys and malleable `R` components — malformed keys die at
//! verification time even if they decode cleanly at admission time.
//!
//! This module authenticates policies; it does not interpret them. What the
//! policy allows is the `PolicyResolver`'s question, and what an operation may
//! do under it is the ContainmentGate's.

use crate::PolicyBinding;
use arkhe_core::{CanonicalEncode, Digest32};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    env,
    time::{SystemTime, UNIX_EPOCH},
};

/// Deployment signature posture. Chosen by the deployment, never by the
/// bundle — a bundle cannot demote itself to development mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignaturePolicy {
    /// Development: unsigned bundles verify without crypto (loudly
    /// documented escape hatch for local work only).
    Auto,
    /// Production: trust store required, signature required, no exceptions.
    Required,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustStoreError {
    EmptyKeyId,
    DuplicateKeyId,
    MalformedKey,
}

/// Deployment-configured key set: `key_id → Ed25519 public key`.
///
/// Admission validates that each key decodes; torsion keys are caught later,
/// by `verify_strict`, at the only place they can be refused with certainty.
#[derive(Debug, Clone, Default)]
pub struct TrustStore {
    anchors: Vec<TrustAnchor>,
    /// Época monotônica de revogação do snapshot de confiança.
    pub revocation_epoch: u64,
    /// TTL máximo de frescor do snapshot de confiança em segundos (`0` quando não configurado).
    pub snapshot_ttl_seconds: u64,
    /// Instante UNIX (segundos) em que o snapshot de confiança foi obtido/carregado.
    pub snapshot_fetched_at: Option<i64>,
    /// Piso monotônico mínimo de `revocation_epoch` exigido localmente pelo verificador.
    min_revocation_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustAnchor {
    pub key_id: String,
    pub public_key: [u8; 32],
}

impl TrustStore {
    pub fn new() -> TrustStore {
        TrustStore::default()
    }

    pub fn insert(
        &mut self,
        key_id: impl Into<String>,
        public_key: [u8; 32],
    ) -> Result<&TrustAnchor, TrustStoreError> {
        let key_id = key_id.into();
        if key_id.is_empty() {
            return Err(TrustStoreError::EmptyKeyId);
        }
        if self.anchors.iter().any(|a| a.key_id == key_id) {
            return Err(TrustStoreError::DuplicateKeyId);
        }
        VerifyingKey::from_bytes(&public_key).map_err(|_| TrustStoreError::MalformedKey)?;
        self.anchors.push(TrustAnchor { key_id, public_key });
        Ok(self.anchors.last().expect("just pushed"))
    }

    /// Convenience: insert the verifying half of a signing key (tests, tooling).
    pub fn insert_signing(
        &mut self,
        key_id: impl Into<String>,
        signer: &SigningKey,
    ) -> Result<&TrustAnchor, TrustStoreError> {
        self.insert(key_id, signer.verifying_key().to_bytes())
    }

    pub fn get(&self, key_id: &str) -> Option<VerifyingKey> {
        let anchor = self.anchors.iter().find(|a| a.key_id == key_id)?;
        VerifyingKey::from_bytes(&anchor.public_key).ok()
    }

    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }

    pub fn len(&self) -> usize {
        self.anchors.len()
    }

    /// Retorna a época monotônica de revogação declarada no snapshot atual.
    pub fn revocation_epoch(&self) -> u64 {
        self.revocation_epoch
    }

    /// Retorna o TTL máximo de frescor do snapshot em segundos.
    pub fn snapshot_ttl_seconds(&self) -> u64 {
        self.snapshot_ttl_seconds
    }

    /// Retorna o timestamp UNIX (segundos) de captura/recarga do snapshot, se configurado.
    pub fn snapshot_fetched_at(&self) -> Option<i64> {
        self.snapshot_fetched_at
    }

    /// Retorna o piso monotônico mínimo de `revocation_epoch` configurado neste `TrustStore`.
    pub fn min_revocation_epoch(&self) -> u64 {
        self.min_revocation_epoch
    }

    /// Define a época de revogação do snapshot atual.
    pub fn with_revocation_epoch(mut self, revocation_epoch: u64) -> Self {
        self.revocation_epoch = revocation_epoch;
        self
    }

    /// Define o piso monotônico mínimo de `revocation_epoch` exigido pelo verificador.
    pub fn with_min_revocation_epoch(mut self, min_revocation_epoch: u64) -> Self {
        self.min_revocation_epoch = self.min_revocation_epoch.max(min_revocation_epoch);
        self
    }

    /// Configura o timestamp de obtenção e o TTL (em segundos) do snapshot de confiança.
    pub fn with_snapshot_ttl(
        mut self,
        snapshot_fetched_at: i64,
        snapshot_ttl_seconds: u64,
    ) -> Self {
        self.snapshot_fetched_at = Some(snapshot_fetched_at);
        self.snapshot_ttl_seconds = snapshot_ttl_seconds;
        self
    }

    /// Atualiza o TTL (em segundos) do snapshot de confiança.
    pub fn set_snapshot_ttl_seconds(&mut self, snapshot_ttl_seconds: u64) {
        self.snapshot_ttl_seconds = snapshot_ttl_seconds;
    }

    /// Atualiza o timestamp UNIX (segundos) de obtenção do snapshot de confiança.
    pub fn set_snapshot_fetched_at(&mut self, snapshot_fetched_at: i64) {
        self.snapshot_fetched_at = Some(snapshot_fetched_at);
    }

    /// Avança monotonicamente o piso mínimo de `revocation_epoch` aceito por este `TrustStore`.
    pub fn advance_min_revocation_epoch(&mut self, epoch: u64) {
        self.min_revocation_epoch = self.min_revocation_epoch.max(epoch);
    }

    /// Verifica fail-closed a monotonicidade de `revocation_epoch` e o frescor do
    /// snapshot de confiança (`snapshot_ttl_seconds`).
    pub fn check_freshness(
        &self,
        min_revocation_epoch: u64,
        now: i64,
    ) -> Result<(), PolicyBundleError> {
        let required_epoch = min_revocation_epoch.max(self.min_revocation_epoch);
        if self.revocation_epoch < required_epoch {
            return Err(PolicyBundleError::StaleRevocationEpoch);
        }
        match self.snapshot_fetched_at {
            None => {
                if self.snapshot_ttl_seconds > 0 {
                    // TTL declarado sem instante de captura comprovável: falha fechada.
                    return Err(PolicyBundleError::SnapshotExpired);
                }
            }
            Some(fetched_at) => {
                if self.snapshot_ttl_seconds == 0 || now < fetched_at {
                    return Err(PolicyBundleError::SnapshotExpired);
                }
                let elapsed = now
                    .checked_sub(fetched_at)
                    .and_then(|delta| u64::try_from(delta).ok())
                    .ok_or(PolicyBundleError::SnapshotExpired)?;
                if elapsed >= self.snapshot_ttl_seconds {
                    return Err(PolicyBundleError::SnapshotExpired);
                }
            }
        }
        Ok(())
    }
}

/// Modelo de custódia declarado para uma chave do Trust Registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CustodyModel {
    SelfCustody,
    IndependentCustodian,
    HsmQuorum,
}

/// Entrada de chave pública de governança no esquema v2 do Trust Registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedGovernanceKey {
    pub key_id: String,
    pub public_key: [u8; 32],
    pub active: bool,
    pub policy_ids: Vec<String>,
    pub valid_from_ms: i64,
    pub valid_until_ms: i64,
    pub org_id: String,
    pub custody_model: CustodyModel,
    pub jurisdiction: String,
}

/// Cabeçalho e conjunto de chaves do Trust Registry com separação institucional,
/// diversidade jurisdicional e frescor de revogação verificável.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GovernanceTrustRegistry {
    pub version: u16,
    pub registry_id: String,
    pub threshold: u16,
    pub min_distinct_orgs: u32,
    pub min_distinct_jurisdictions: u32,
    pub min_independent_custody: u32,
    pub revocation_epoch: u64,
    pub snapshot_issued_at: i64,
    pub snapshot_ttl_seconds: u64,
    pub keys: Vec<TrustedGovernanceKey>,
}

/// Aprovação assinada por um signatário identificado no Trust Registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuorumApproval {
    pub key_id: String,
    pub signature_hex: String,
}

/// Resultado verificado de um quórum do Trust Registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedQuorum {
    pub approval_valid_until_ms: i64,
    pub distinct_orgs: u32,
    pub distinct_jurisdictions: u32,
    pub independent_custody_signers: u32,
    pub revocation_epoch: u64,
}

/// Erros tipados na validação e verificação de quórum do Trust Registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustRegistryError {
    InvalidRegistry(&'static str),
    InvalidKey(&'static str),
    RegistryDigestMismatch,
    QuorumNotMet {
        required: usize,
        found: usize,
    },
    DuplicateSigner(String),
    UnknownSigner(String),
    SignerInactiveOrOutOfScope(String),
    InvalidSignature(String),
    InsufficientInstitutionalSeparation {
        required: u32,
        found: u32,
    },
    InsufficientJurisdictionalDiversity {
        required: u32,
        found: u32,
    },
    InsufficientCustodyIndependence {
        required: u32,
        found: u32,
    },
    StaleRevocationEpoch {
        pinned_min_epoch: u64,
        found_epoch: u64,
    },
    SnapshotExpired {
        snapshot_issued_at: i64,
        snapshot_ttl_seconds: u64,
        now: i64,
    },
}

impl std::fmt::Display for TrustRegistryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidRegistry(msg) => write!(f, "registro inválido: {msg}"),
            Self::InvalidKey(msg) => write!(f, "chave de registro inválida: {msg}"),
            Self::RegistryDigestMismatch => {
                write!(f, "digest do registro não corresponde ao pin independente")
            }
            Self::QuorumNotMet { required, found } => {
                write!(f, "quórum insuficiente: exigido {required}, obtido {found}")
            }
            Self::DuplicateSigner(id) => write!(f, "signatário duplicado: {id}"),
            Self::UnknownSigner(id) => write!(f, "signatário desconhecido: {id}"),
            Self::SignerInactiveOrOutOfScope(id) => {
                write!(f, "signatário revogado, expirado ou fora de escopo: {id}")
            }
            Self::InvalidSignature(id) => write!(f, "assinatura inválida para signatário: {id}"),
            Self::InsufficientInstitutionalSeparation { required, found } => write!(
                f,
                "separação institucional insuficiente: exigido {required} organizações distintas, obtido {found}"
            ),
            Self::InsufficientJurisdictionalDiversity { required, found } => write!(
                f,
                "diversidade jurisdicional insuficiente: exigido {required} jurisdições distintas, obtido {found}"
            ),
            Self::InsufficientCustodyIndependence { required, found } => write!(
                f,
                "independência de custódia insuficiente: exigido {required} signatários com custódia independente, obtido {found}"
            ),
            Self::StaleRevocationEpoch {
                pinned_min_epoch,
                found_epoch,
            } => write!(
                f,
                "revocation_epoch obsoleto: mínimo pinado {pinned_min_epoch}, obtido {found_epoch}"
            ),
            Self::SnapshotExpired {
                snapshot_issued_at,
                snapshot_ttl_seconds,
                now,
            } => write!(
                f,
                "snapshot do registro expirado ou inválido temporalmente (issued_at={snapshot_issued_at}, ttl={snapshot_ttl_seconds}s, now={now})"
            ),
        }
    }
}

impl std::error::Error for TrustRegistryError {}

impl GovernanceTrustRegistry {
    /// Identidade canônica BLAKE3 do snapshot do Trust Registry v2.
    pub fn digest(&self) -> Digest32 {
        let keys: Vec<_> = self
            .keys
            .iter()
            .map(|key| {
                serde_json::json!({
                    "key_id": key.key_id,
                    "public_key": key.public_key,
                    "active": if key.active { "true" } else { "false" },
                    "policy_ids": key.policy_ids,
                    "valid_from_ms": key.valid_from_ms,
                    "valid_until_ms": key.valid_until_ms,
                    "org_id": key.org_id,
                    "custody_model": key.custody_model,
                    "jurisdiction": key.jurisdiction,
                })
            })
            .collect();
        Digest32::blake3(
            b"AKG:TRIAGE:GOVERNANCE-REGISTRY:v2\0",
            &arkhe_core::canonical::encode_value(&serde_json::json!({
                "version": self.version,
                "registry_id": self.registry_id,
                "threshold": self.threshold,
                "min_distinct_orgs": self.min_distinct_orgs,
                "min_distinct_jurisdictions": self.min_distinct_jurisdictions,
                "min_independent_custody": self.min_independent_custody,
                "revocation_epoch": self.revocation_epoch,
                "snapshot_issued_at": self.snapshot_issued_at,
                "snapshot_ttl_seconds": self.snapshot_ttl_seconds,
                "keys": keys,
            })),
        )
    }

    /// Valida invariantes estruturais do Trust Registry v2 (fail-closed).
    pub fn validate(&self) -> Result<(), TrustRegistryError> {
        if self.version != 2
            || self.registry_id.trim().is_empty()
            || self.registry_id.len() > 128
            || self.threshold < 2
            || usize::from(self.threshold) > self.keys.len()
            || self.keys.len() > 32
            || self.min_distinct_orgs < 1
            || (self.min_distinct_orgs as usize) > self.keys.len()
            || (self.min_distinct_jurisdictions as usize) > self.keys.len()
            || (self.min_independent_custody as usize) > self.keys.len()
            || self.snapshot_issued_at < 0
            || self.snapshot_ttl_seconds == 0
        {
            return Err(TrustRegistryError::InvalidRegistry(
                "registro v2 exige versão 2, quórum >= 2, min_distinct_orgs >= 1, min_independent_custody <= total de chaves, snapshot_ttl_seconds > 0 e chaves suficientes",
            ));
        }
        for (i, key) in self.keys.iter().enumerate() {
            let public = VerifyingKey::from_bytes(&key.public_key)
                .map_err(|_| TrustRegistryError::InvalidKey("chave pública Ed25519 malformada"))?;
            if key.key_id.trim().is_empty()
                || key.key_id != key.key_id.trim()
                || key.key_id.len() > 128
                || public.is_weak()
                || key.policy_ids.is_empty()
                || key.policy_ids.len() > 32
                || key
                    .policy_ids
                    .iter()
                    .any(|id| id.trim().is_empty() || id.len() > 128)
                || key.valid_from_ms < 0
                || key.valid_until_ms <= key.valid_from_ms
                || key.org_id.trim().is_empty()
                || key.org_id != key.org_id.trim()
                || key.org_id.len() > 128
                || key.jurisdiction.trim().is_empty()
                || key.jurisdiction != key.jurisdiction.trim()
                || key.jurisdiction.len() > 64
                || self.keys[..i]
                    .iter()
                    .any(|other| other.key_id == key.key_id || other.public_key == key.public_key)
            {
                return Err(TrustRegistryError::InvalidKey(
                    "chave duplicada, fraca, sem escopo ou sem metadados válidos de org_id/jurisdiction",
                ));
            }
        }
        Ok(())
    }

    /// Verifica um quórum de aprovações com tempo em segundos Unix.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_quorum<F>(
        &self,
        policy_id: &str,
        approvals: &[QuorumApproval],
        independently_pinned_registry_digest: Digest32,
        pinned_min_epoch: u64,
        now_secs: i64,
        signing_bytes_for_key: F,
    ) -> Result<VerifiedQuorum, TrustRegistryError>
    where
        F: Fn(&str) -> Vec<u8>,
    {
        self.verify_quorum_ms(
            policy_id,
            approvals,
            independently_pinned_registry_digest,
            pinned_min_epoch,
            now_secs.saturating_mul(1_000),
            signing_bytes_for_key,
        )
    }

    /// Verifica um quórum de aprovações com tempo em milissegundos Unix, impondo:
    /// - pin independente do digest do registro;
    /// - frescor de revogação (`revocation_epoch >= pinned_min_epoch`);
    /// - validade do snapshot (`snapshot_issued_at <= now <= snapshot_issued_at + snapshot_ttl_seconds`);
    /// - quórum mínimo (`threshold`) com assinaturas Ed25519 estritas e chaves ativas no escopo;
    /// - separação institucional (`distinct_orgs >= min_distinct_orgs`);
    /// - diversidade jurisdicional (`distinct_jurisdictions >= min_distinct_jurisdictions`);
    /// - independência de custódia (`independent_custody_signers >= min_independent_custody`).
    #[allow(clippy::too_many_arguments)]
    pub fn verify_quorum_ms<F>(
        &self,
        policy_id: &str,
        approvals: &[QuorumApproval],
        independently_pinned_registry_digest: Digest32,
        pinned_min_epoch: u64,
        now_ms: i64,
        signing_bytes_for_key: F,
    ) -> Result<VerifiedQuorum, TrustRegistryError>
    where
        F: Fn(&str) -> Vec<u8>,
    {
        self.validate()?;
        if independently_pinned_registry_digest == Digest32::ZERO
            || self.digest() != independently_pinned_registry_digest
        {
            return Err(TrustRegistryError::RegistryDigestMismatch);
        }
        if self.revocation_epoch < pinned_min_epoch {
            return Err(TrustRegistryError::StaleRevocationEpoch {
                pinned_min_epoch,
                found_epoch: self.revocation_epoch,
            });
        }
        let now_secs = now_ms.div_euclid(1_000);
        let issued_at_ms = i128::from(self.snapshot_issued_at) * 1_000;
        let expires_at_ms = i128::from(self.snapshot_issued_at)
            .checked_add(i128::from(self.snapshot_ttl_seconds))
            .and_then(|s| s.checked_mul(1_000))
            .ok_or(TrustRegistryError::SnapshotExpired {
                snapshot_issued_at: self.snapshot_issued_at,
                snapshot_ttl_seconds: self.snapshot_ttl_seconds,
                now: now_secs,
            })?;
        if i128::from(now_ms) < issued_at_ms || i128::from(now_ms) > expires_at_ms {
            return Err(TrustRegistryError::SnapshotExpired {
                snapshot_issued_at: self.snapshot_issued_at,
                snapshot_ttl_seconds: self.snapshot_ttl_seconds,
                now: now_secs,
            });
        }
        if approvals.len() < usize::from(self.threshold) || approvals.len() > self.keys.len() {
            return Err(TrustRegistryError::QuorumNotMet {
                required: usize::from(self.threshold),
                found: approvals.len(),
            });
        }

        let mut seen_keys = std::collections::HashSet::new();
        let mut distinct_orgs = std::collections::HashSet::new();
        let mut distinct_jurisdictions = std::collections::HashSet::new();
        let mut independent_custody_signers: u32 = 0;
        let mut approval_valid_until_ms = i64::MAX;

        for approval in approvals {
            if !seen_keys.insert(approval.key_id.as_str()) {
                return Err(TrustRegistryError::DuplicateSigner(approval.key_id.clone()));
            }
            let root = self
                .keys
                .iter()
                .find(|key| key.key_id == approval.key_id)
                .ok_or_else(|| TrustRegistryError::UnknownSigner(approval.key_id.clone()))?;
            if !root.active
                || !root.policy_ids.iter().any(|id| id == policy_id)
                || now_ms < root.valid_from_ms
                || now_ms >= root.valid_until_ms
            {
                return Err(TrustRegistryError::SignerInactiveOrOutOfScope(
                    approval.key_id.clone(),
                ));
            }
            let key = VerifyingKey::from_bytes(&root.public_key)
                .map_err(|_| TrustRegistryError::InvalidKey("chave pública Ed25519 inválida"))?;
            let sig_bytes = hex::decode(&approval.signature_hex)
                .map_err(|_| TrustRegistryError::InvalidSignature(approval.key_id.clone()))?;
            let signature = Signature::from_slice(&sig_bytes)
                .map_err(|_| TrustRegistryError::InvalidSignature(approval.key_id.clone()))?;
            key.verify_strict(&signing_bytes_for_key(&approval.key_id), &signature)
                .map_err(|_| TrustRegistryError::InvalidSignature(approval.key_id.clone()))?;

            distinct_orgs.insert(root.org_id.to_ascii_lowercase());
            distinct_jurisdictions.insert(root.jurisdiction.to_ascii_uppercase());
            if matches!(
                root.custody_model,
                CustodyModel::IndependentCustodian | CustodyModel::HsmQuorum
            ) {
                independent_custody_signers += 1;
            }
            approval_valid_until_ms = approval_valid_until_ms.min(root.valid_until_ms);
        }

        let found_orgs = distinct_orgs.len() as u32;
        if found_orgs < self.min_distinct_orgs {
            return Err(TrustRegistryError::InsufficientInstitutionalSeparation {
                required: self.min_distinct_orgs,
                found: found_orgs,
            });
        }
        let found_jurisdictions = distinct_jurisdictions.len() as u32;
        if found_jurisdictions < self.min_distinct_jurisdictions {
            return Err(TrustRegistryError::InsufficientJurisdictionalDiversity {
                required: self.min_distinct_jurisdictions,
                found: found_jurisdictions,
            });
        }
        if independent_custody_signers < self.min_independent_custody {
            return Err(TrustRegistryError::InsufficientCustodyIndependence {
                required: self.min_independent_custody,
                found: independent_custody_signers,
            });
        }

        Ok(VerifiedQuorum {
            approval_valid_until_ms,
            distinct_orgs: found_orgs,
            distinct_jurisdictions: found_jurisdictions,
            independent_custody_signers,
            revocation_epoch: self.revocation_epoch,
        })
    }
}

/// The policy body. Opaque here: consumers (`PolicyResolver`) interpret the
/// statements; this module only authenticates them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyPayload {
    pub policy_id: String,
    pub statements: Value,
}

impl CanonicalEncode for PolicyPayload {
    const DOMAIN_OBJECT: &'static [u8] = b"AKG:POLICY:PAYLOAD:v1\0";
    fn unsigned_projection(&self) -> Value {
        serde_json::json!({
            "policy_id": self.policy_id,
            "statements": self.statements,
        })
    }
}

impl PolicyPayload {
    /// Digest a `PolicyBinding` cites.
    pub fn digest(&self) -> Digest32 {
        CanonicalEncode::object_digest(self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyBundleError {
    /// `Required` posture with no trust store configured.
    TrustStoreRequired,
    /// `Required` posture and the bundle carries no signature.
    UnsignedBundle,
    /// `version` is 0, or below the bundle's own `min_version` floor.
    MalformedVersion,
    /// Self-inconsistent validity window (`issued_at > expires_at`).
    MalformedWindow,
    /// `version < current_version` or `version < min_version`.
    RollbackDetected,
    /// `key_id` resolves to no deployment anchor.
    UnknownKey,
    /// Signature fails `verify_strict` (bad, malleable, or torsion).
    InvalidSignature,
    /// `now < issued_at`.
    NotYetValid,
    /// `now >= expires_at`.
    Expired,
    /// Development-only key identifier (`NOT-FOR-PRODUCTION`) refused under `SignaturePolicy::Required`.
    DevKeyForbiddenInProduction,
    /// `revocation_epoch` do snapshot de confiança é menor que o piso monotônico exigido.
    StaleRevocationEpoch,
    /// Snapshot de confiança expirou além de `snapshot_ttl_seconds` ou carece de frescor comprovável.
    SnapshotExpired,
}

impl crate::P2CanonicalError for PolicyBundleError {
    fn p2_canonical_code(&self) -> crate::P2CanonicalErrorCode {
        match self {
            Self::Expired | Self::StaleRevocationEpoch | Self::SnapshotExpired => {
                crate::P2CanonicalErrorCode::RevokedAtUse
            }
            Self::RollbackDetected | Self::DevKeyForbiddenInProduction | Self::UnsignedBundle => {
                crate::P2CanonicalErrorCode::BypassAttemptDenied
            }
            Self::TrustStoreRequired
            | Self::MalformedVersion
            | Self::MalformedWindow
            | Self::UnknownKey
            | Self::InvalidSignature
            | Self::NotYetValid => crate::P2CanonicalErrorCode::TargetAuthRejected,
        }
    }
}

/// Versioned policy payload with issuer metadata and an Ed25519 signature
/// over the canonical unsigned projection (which excludes the signature —
/// AKG-CBOR-v1 doctrine, as in `GovernanceRoster` approvals).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPolicyBundle {
    pub payload: PolicyPayload,
    /// strictly increasing; first policy version is 1
    pub version: u64,
    /// rollback floor: versions below this are refused even when signed
    pub min_version: u64,
    pub issuer: String,
    pub key_id: String,
    /// unix seconds, inclusive
    pub issued_at: i64,
    /// unix seconds, exclusive
    pub expires_at: i64,
    /// `None` only verifies under `SignaturePolicy::Auto` (development)
    #[serde(default, with = "opt_sig64")]
    pub signature: Option<[u8; 64]>,
}

impl CanonicalEncode for SignedPolicyBundle {
    const DOMAIN_OBJECT: &'static [u8] = b"AKG:POLICY:BUNDLE:v1\0";
    fn unsigned_projection(&self) -> Value {
        serde_json::json!({
            "payload": self.payload,
            "version": self.version,
            "min_version": self.min_version,
            "issuer": self.issuer,
            "key_id": self.key_id,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
        })
    }
}

impl SignedPolicyBundle {
    /// Digest over the whole unsigned bundle (anchoring, envelopes).
    pub fn digest(&self) -> Digest32 {
        CanonicalEncode::object_digest(self)
    }

    /// Digest over the policy payload alone — what a `PolicyBinding` cites.
    pub fn payload_digest(&self) -> Digest32 {
        self.payload.digest()
    }

    /// Re-derive everything a reader of a stored bundle must check. Fail
    /// closed: any unchecked condition is an error, never a pass. On success
    /// returns the binding the policy digest in a gate decision should cite.
    pub fn verify(
        &self,
        trust_store: &TrustStore,
        current_version: u64,
        policy: SignaturePolicy,
        now: i64,
    ) -> Result<PolicyBinding, PolicyBundleError> {
        self.verify_with_revocation_epoch(
            trust_store,
            current_version,
            trust_store.min_revocation_epoch(),
            policy,
            now,
        )
    }

    /// Verifica o bundle exigindo também um piso explícito de `revocation_epoch`
    /// e o frescor do snapshot de confiança (`snapshot_ttl_seconds`).
    pub fn verify_with_revocation_epoch(
        &self,
        trust_store: &TrustStore,
        current_version: u64,
        min_revocation_epoch: u64,
        policy: SignaturePolicy,
        now: i64,
    ) -> Result<PolicyBinding, PolicyBundleError> {
        if policy == SignaturePolicy::Required && trust_store.is_empty() {
            return Err(PolicyBundleError::TrustStoreRequired);
        }
        if policy == SignaturePolicy::Required && self.key_id.contains("NOT-FOR-PRODUCTION") {
            return Err(PolicyBundleError::DevKeyForbiddenInProduction);
        }
        trust_store.check_freshness(min_revocation_epoch, now)?;
        if self.version == 0 || self.version < self.min_version {
            return Err(PolicyBundleError::MalformedVersion);
        }
        if self.issued_at > self.expires_at {
            return Err(PolicyBundleError::MalformedWindow);
        }
        if self.version < current_version {
            return Err(PolicyBundleError::RollbackDetected);
        }
        if now < self.issued_at {
            return Err(PolicyBundleError::NotYetValid);
        }
        if now >= self.expires_at {
            return Err(PolicyBundleError::Expired);
        }
        let signature = match self.signature {
            None => {
                return match policy {
                    SignaturePolicy::Required => Err(PolicyBundleError::UnsignedBundle),
                    SignaturePolicy::Auto => Ok(self.binding()),
                }
            }
            Some(sig) => sig,
        };
        let key = trust_store
            .get(&self.key_id)
            .ok_or(PolicyBundleError::UnknownKey)?;
        key.verify_strict(&self.canonical_bytes(), &Signature::from_bytes(&signature))
            .map_err(|_| PolicyBundleError::InvalidSignature)?;
        Ok(self.binding())
    }

    fn binding(&self) -> PolicyBinding {
        PolicyBinding {
            policy_id: self.payload.policy_id.clone(),
            version: self.version,
            policy_digest: self.payload_digest(),
        }
    }
}

/// Convenience for building a signed bundle in tests and tooling. The
/// signature covers the canonical bytes of everything but itself.
#[allow(clippy::too_many_arguments)]
pub fn sign_policy_bundle(
    payload: PolicyPayload,
    version: u64,
    min_version: u64,
    issuer: &str,
    key_id: &str,
    issued_at: i64,
    expires_at: i64,
    signer: &SigningKey,
) -> SignedPolicyBundle {
    let mut bundle = SignedPolicyBundle {
        payload,
        version,
        min_version,
        issuer: issuer.into(),
        key_id: key_id.into(),
        issued_at,
        expires_at,
        signature: None,
    };
    let signature = signer.sign(&bundle.canonical_bytes());
    bundle.signature = Some(signature.to_bytes());
    bundle
}

/// Variável de ambiente para o piso monotônico mínimo de `revocation_epoch` do `TrustStore`.
pub const ENV_TRUST_MIN_REVOCATION_EPOCH: &str = "ARKHE_TRUST_MIN_REVOCATION_EPOCH";
/// Variável de ambiente para o TTL máximo (em segundos) de frescor do snapshot do `TrustStore`.
pub const ENV_TRUST_SNAPSHOT_TTL_SECONDS: &str = "ARKHE_TRUST_SNAPSHOT_TTL_SECONDS";

/// Modo de validação de frescor aplicado ao carregar um [`TrustStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TrustStoreLoadMode {
    /// Modo de compatibilidade: propaga metadados de frescor quando presentes sem exigir
    /// `snapshot_ttl_seconds > 0` em configurações legadas.
    #[default]
    Compat,
    /// Modo produção (fail-closed): exige `snapshot_ttl_seconds > 0`, instante de captura
    /// verificável e `revocation_epoch >= min_revocation_epoch`.
    Production,
}

/// Metadados de frescor de snapshot do Trust Registry v2 propagados ao [`TrustStore`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustStoreFreshness {
    /// Época monotônica de revogação declarada no snapshot de confiança.
    #[serde(default)]
    pub revocation_epoch: Option<u64>,
    /// Piso monotônico mínimo de `revocation_epoch` exigido localmente.
    #[serde(default)]
    pub min_revocation_epoch: Option<u64>,
    /// TTL máximo de frescor do snapshot em segundos.
    #[serde(default)]
    pub snapshot_ttl_seconds: Option<u64>,
    /// Instante UNIX (segundos) de obtenção/emissão do snapshot de confiança.
    #[serde(default, alias = "snapshot_issued_at")]
    pub snapshot_fetched_at: Option<i64>,
}

/// Entrada normalizada de âncora Ed25519 para construção compartilhada de [`TrustStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustStoreAnchorInput {
    pub key_id: String,
    pub public_key: [u8; 32],
}

/// Opções canônicas compartilhadas pelos loaders de [`TrustStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustStoreLoadOptions {
    pub mode: TrustStoreLoadMode,
    pub allow_empty: bool,
    pub min_revocation_epoch_override: Option<u64>,
    pub snapshot_ttl_seconds_override: Option<u64>,
    pub now: Option<i64>,
}

impl Default for TrustStoreLoadOptions {
    fn default() -> Self {
        Self::compat()
    }
}

impl TrustStoreLoadOptions {
    /// Opções padrão em modo de compatibilidade.
    pub fn compat() -> Self {
        Self {
            mode: TrustStoreLoadMode::Compat,
            allow_empty: false,
            min_revocation_epoch_override: None,
            snapshot_ttl_seconds_override: None,
            now: None,
        }
    }

    /// Opções fail-closed de produção com instante de referência explícito.
    pub fn production(now: i64) -> Self {
        Self {
            mode: TrustStoreLoadMode::Production,
            allow_empty: false,
            min_revocation_epoch_override: None,
            snapshot_ttl_seconds_override: None,
            now: Some(now),
        }
    }

    /// Lê `ARKHE_TRUST_MIN_REVOCATION_EPOCH` e `ARKHE_TRUST_SNAPSHOT_TTL_SECONDS` usando
    /// uma função de consulta de ambiente (falha fechada em valores malformados).
    pub fn from_env_with<F>(mode: TrustStoreLoadMode, mut get_env: F) -> Result<Self, String>
    where
        F: FnMut(&str) -> Option<String>,
    {
        let min_revocation_epoch_override = match get_env(ENV_TRUST_MIN_REVOCATION_EPOCH) {
            Some(raw) if !raw.trim().is_empty() => Some(
                raw.trim()
                    .parse::<u64>()
                    .map_err(|_| format!("invalid {ENV_TRUST_MIN_REVOCATION_EPOCH}: {raw:?}"))?,
            ),
            _ => None,
        };
        let snapshot_ttl_seconds_override = match get_env(ENV_TRUST_SNAPSHOT_TTL_SECONDS) {
            Some(raw) if !raw.trim().is_empty() => Some(
                raw.trim()
                    .parse::<u64>()
                    .map_err(|_| format!("invalid {ENV_TRUST_SNAPSHOT_TTL_SECONDS}: {raw:?}"))?,
            ),
            _ => None,
        };
        Ok(Self {
            mode,
            allow_empty: false,
            min_revocation_epoch_override,
            snapshot_ttl_seconds_override,
            now: None,
        })
    }

    /// Lê as variáveis de ambiente de frescor no modo informado.
    pub fn from_env(mode: TrustStoreLoadMode) -> Result<Self, String> {
        Self::from_env_with(mode, |name| env::var(name).ok())
    }

    /// Opções de produção fail-closed lidas das variáveis de ambiente dedicadas.
    pub fn production_from_env() -> Result<Self, String> {
        Self::from_env(TrustStoreLoadMode::Production)
    }

    /// Opções de compatibilidade lidas das variáveis de ambiente dedicadas.
    pub fn compat_from_env() -> Result<Self, String> {
        Self::from_env(TrustStoreLoadMode::Compat)
    }

    /// Define o piso monotônico mínimo de `revocation_epoch`.
    pub fn with_min_revocation_epoch(mut self, epoch: u64) -> Self {
        self.min_revocation_epoch_override = Some(
            self.min_revocation_epoch_override
                .map_or(epoch, |prev| prev.max(epoch)),
        );
        self
    }

    /// Define o TTL máximo (em segundos) do snapshot de confiança.
    pub fn with_snapshot_ttl_seconds(mut self, ttl_seconds: u64) -> Self {
        self.snapshot_ttl_seconds_override = Some(ttl_seconds);
        self
    }

    /// Define o timestamp UNIX (segundos) usado na validação de frescor.
    pub fn with_now(mut self, now: i64) -> Self {
        self.now = Some(now);
        self
    }

    /// Permite construir um [`TrustStore`] vazio para conjuntos opcionais (ex.: revisores).
    pub fn with_allow_empty(mut self, allow_empty: bool) -> Self {
        self.allow_empty = allow_empty;
        self
    }
}

fn current_unix_timestamp() -> Result<i64, String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock before unix epoch".to_string())?
        .as_secs();
    i64::try_from(now).map_err(|_| "system clock overflow".to_string())
}

fn resolve_now(explicit: Option<i64>) -> Result<i64, String> {
    match explicit {
        Some(ts) => Ok(ts),
        None => current_unix_timestamp(),
    }
}

/// Decodifica uma chave pública Ed25519 em hexadecimal (64 caracteres) com validação estrita.
pub fn decode_hex_verifying_key(
    key_id: &str,
    hex_key: &str,
    label: &str,
) -> Result<[u8; 32], String> {
    let bytes = hex::decode(hex_key.trim())
        .map_err(|_| format!("{label}: invalid hex verifying key for key_id {key_id:?}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("{label}: verifying key for key_id {key_id:?} must be 32 bytes"))
}

fn decode_json_public_key(key_id: &str, value: &Value, label: &str) -> Result<[u8; 32], String> {
    if let Some(hex_str) = value.as_str() {
        return decode_hex_verifying_key(key_id, hex_str, label);
    }
    if let Some(arr) = value.as_array() {
        if arr.len() != 32 {
            return Err(format!(
                "{label}: verifying key array for key_id {key_id:?} must have 32 bytes"
            ));
        }
        let mut out = [0u8; 32];
        for (idx, item) in arr.iter().enumerate() {
            let byte = item
                .as_u64()
                .and_then(|v| u8::try_from(v).ok())
                .ok_or_else(|| {
                    format!("{label}: invalid byte at index {idx} for key_id {key_id:?}")
                })?;
            out[idx] = byte;
        }
        return Ok(out);
    }
    Err(format!(
        "{label}: verifying key for key_id {key_id:?} must be 64-char hex string or 32-byte array"
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StructuredTrustStorePayload {
    #[serde(default)]
    #[allow(dead_code)]
    version: Option<u16>,
    #[serde(default)]
    #[allow(dead_code)]
    registry_id: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    threshold: Option<u16>,
    #[serde(default)]
    #[allow(dead_code)]
    min_distinct_orgs: Option<u32>,
    #[serde(default)]
    #[allow(dead_code)]
    min_distinct_jurisdictions: Option<u32>,
    #[serde(default)]
    #[allow(dead_code)]
    min_independent_custody: Option<u32>,
    #[serde(default)]
    revocation_epoch: Option<u64>,
    #[serde(default)]
    min_revocation_epoch: Option<u64>,
    #[serde(default)]
    snapshot_ttl_seconds: Option<u64>,
    #[serde(default)]
    snapshot_fetched_at: Option<i64>,
    #[serde(default)]
    snapshot_issued_at: Option<i64>,
    #[serde(default)]
    keys: Option<Value>,
    #[serde(default)]
    anchors: Option<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StructuredTrustStoreKeyEntry {
    key_id: String,
    #[serde(default)]
    public_key: Option<Value>,
    #[serde(default)]
    public_key_hex: Option<String>,
    #[serde(default)]
    active: Option<bool>,
    #[serde(default)]
    #[allow(dead_code)]
    policy_ids: Option<Vec<String>>,
    #[serde(default)]
    #[allow(dead_code)]
    valid_from_ms: Option<i64>,
    #[serde(default)]
    #[allow(dead_code)]
    valid_until_ms: Option<i64>,
    #[serde(default)]
    #[allow(dead_code)]
    org_id: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    custody_model: Option<CustodyModel>,
    #[serde(default)]
    #[allow(dead_code)]
    jurisdiction: Option<String>,
}

/// Constrói um [`TrustStore`] a partir de âncoras Ed25519 normalizadas e metadados de frescor.
///
/// Aplica `with_revocation_epoch`, `with_min_revocation_epoch` e `with_snapshot_ttl` e, em
/// [`TrustStoreLoadMode::Production`], rejeita fail-closed configurações sem
/// `snapshot_ttl_seconds > 0` ou reprovadas em [`TrustStore::check_freshness`].
pub fn build_trust_store_from_anchors(
    label: &str,
    anchors: Vec<TrustStoreAnchorInput>,
    freshness: TrustStoreFreshness,
    options: TrustStoreLoadOptions,
) -> Result<TrustStore, String> {
    if anchors.is_empty() && !options.allow_empty {
        return Err(format!(
            "{label}: trust store must contain at least one verifying key"
        ));
    }
    let mut store = TrustStore::new();
    for anchor in anchors {
        store
            .insert(anchor.key_id, anchor.public_key)
            .map_err(|e| format!("{label}: trust store rejected anchor: {e:?}"))?;
    }

    let revocation_epoch = freshness.revocation_epoch.unwrap_or(0);
    let min_revocation_epoch = freshness
        .min_revocation_epoch
        .unwrap_or(0)
        .max(options.min_revocation_epoch_override.unwrap_or(0));
    let effective_ttl = match (
        freshness.snapshot_ttl_seconds,
        options.snapshot_ttl_seconds_override,
    ) {
        (Some(0), _) | (_, Some(0)) => Some(0),
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(v), None) | (None, Some(v)) => Some(v),
        (None, None) => None,
    };

    store = store.with_revocation_epoch(revocation_epoch);
    if min_revocation_epoch > 0 {
        store = store.with_min_revocation_epoch(min_revocation_epoch);
    }

    match effective_ttl {
        Some(0) => {
            if options.mode == TrustStoreLoadMode::Production {
                return Err(format!(
                    "{label}: FAIL_CLOSED snapshot_ttl_seconds must be > 0 in production mode"
                ));
            }
            if let Some(fetched_at) = freshness.snapshot_fetched_at {
                store = store.with_snapshot_ttl(fetched_at, 0);
            }
        }
        Some(ttl) => {
            let fetched_at = match freshness.snapshot_fetched_at {
                Some(ts) => ts,
                None => resolve_now(options.now)?,
            };
            store = store.with_snapshot_ttl(fetched_at, ttl);
        }
        None => {
            if options.mode == TrustStoreLoadMode::Production {
                return Err(format!(
                    "{label}: FAIL_CLOSED snapshot_ttl_seconds > 0 is required in production mode"
                ));
            }
            if let Some(fetched_at) = freshness.snapshot_fetched_at {
                store.set_snapshot_fetched_at(fetched_at);
            }
        }
    }

    if options.mode == TrustStoreLoadMode::Production {
        let now = resolve_now(options.now)?;
        store.check_freshness(min_revocation_epoch, now).map_err(|e| {
            format!(
                "{label}: FAIL_CLOSED trust store freshness check failed (revocation_epoch={revocation_epoch}, min_revocation_epoch={min_revocation_epoch}, ttl={effective_ttl:?}, err={e:?})"
            )
        })?;
    }

    Ok(store)
}

/// Parser canônico SSOT de [`TrustStore`] (mapa plano legado ou payload Trust Registry v2).
///
/// Impõe F0.1 fail-closed:
/// - rejeita chaves JSON duplicadas em qualquer profundidade via
///   [`arkhe_verify_core::parse_json_value_no_duplicate_keys`];
/// - rejeita campos desconhecidos em payloads estruturados / Trust Registry v2;
/// - aplica validações de frescor (`revocation_epoch`, `snapshot_ttl_seconds`, `snapshot_fetched_at`).
pub fn parse_trust_store_json_with_options(
    raw: &str,
    options: TrustStoreLoadOptions,
) -> Result<TrustStore, String> {
    const LABEL: &str = "trust_store";
    let value = arkhe_verify_core::parse_json_str_no_duplicate_keys(raw)
        .map_err(|e| format!("invalid trust store JSON: {e}"))?;
    let obj = value
        .as_object()
        .ok_or_else(|| "invalid trust store JSON: expected top-level JSON object".to_string())?;

    let is_structured = obj.contains_key("keys")
        || obj.contains_key("anchors")
        || obj.contains_key("revocation_epoch")
        || obj.contains_key("min_revocation_epoch")
        || obj.contains_key("snapshot_ttl_seconds")
        || obj.contains_key("snapshot_fetched_at")
        || obj.contains_key("snapshot_issued_at")
        || obj.contains_key("version")
        || obj.contains_key("registry_id");

    if !is_structured {
        let keys: BTreeMap<String, String> =
            serde_json::from_value(value).map_err(|e| format!("invalid trust store JSON: {e}"))?;
        let mut anchors = Vec::with_capacity(keys.len());
        for (key_id, hex_key) in keys {
            let public_key = decode_hex_verifying_key(&key_id, &hex_key, LABEL)?;
            anchors.push(TrustStoreAnchorInput { key_id, public_key });
        }
        return build_trust_store_from_anchors(
            LABEL,
            anchors,
            TrustStoreFreshness::default(),
            options,
        );
    }

    let structured: StructuredTrustStorePayload =
        serde_json::from_value(value).map_err(|e| format!("invalid trust store JSON: {e}"))?;

    let snapshot_fetched_at = match (
        structured.snapshot_fetched_at,
        structured.snapshot_issued_at,
    ) {
        (Some(fetched), Some(issued)) if fetched != issued => {
            return Err(
                "invalid trust store JSON: conflicting \"snapshot_fetched_at\" and \"snapshot_issued_at\""
                    .to_string(),
            );
        }
        (Some(ts), _) | (None, Some(ts)) => Some(ts),
        (None, None) => None,
    };

    let freshness = TrustStoreFreshness {
        revocation_epoch: structured.revocation_epoch,
        min_revocation_epoch: structured.min_revocation_epoch,
        snapshot_ttl_seconds: structured.snapshot_ttl_seconds,
        snapshot_fetched_at,
    };

    let keys_value = match (structured.keys, structured.anchors) {
        (Some(_), Some(_)) => {
            return Err(
                "invalid trust store JSON: payload must not specify both \"keys\" and \"anchors\""
                    .to_string(),
            );
        }
        (Some(v), None) | (None, Some(v)) => v,
        (None, None) => {
            return Err(
                "invalid trust store JSON: structured payload must include \"keys\" or \"anchors\""
                    .to_string(),
            );
        }
    };

    let mut anchors = Vec::new();
    match keys_value {
        Value::Object(map) => {
            for (key_id, key_val) in map {
                let public_key = decode_json_public_key(&key_id, &key_val, LABEL)?;
                anchors.push(TrustStoreAnchorInput { key_id, public_key });
            }
        }
        Value::Array(entries) => {
            for (idx, entry) in entries.into_iter().enumerate() {
                let parsed: StructuredTrustStoreKeyEntry = serde_json::from_value(entry)
                    .map_err(|e| format!("{LABEL}: key entry #{idx} invalid: {e}"))?;
                if parsed.active == Some(false) {
                    continue;
                }
                let public_key = match (
                    parsed.public_key_hex.as_deref(),
                    parsed.public_key.as_ref(),
                ) {
                    (Some(_), Some(_)) => {
                        return Err(format!(
                            "{LABEL}: key entry #{idx} ({:?}) must not specify both \"public_key_hex\" and \"public_key\"",
                            parsed.key_id
                        ));
                    }
                    (Some(hex_str), None) => {
                        decode_hex_verifying_key(&parsed.key_id, hex_str, LABEL)?
                    }
                    (None, Some(val)) => decode_json_public_key(&parsed.key_id, val, LABEL)?,
                    (None, None) => {
                        return Err(format!(
                            "{LABEL}: key entry #{idx} ({:?}) missing \"public_key_hex\" or \"public_key\"",
                            parsed.key_id
                        ));
                    }
                };
                anchors.push(TrustStoreAnchorInput {
                    key_id: parsed.key_id,
                    public_key,
                });
            }
        }
        _ => {
            return Err(
                "invalid trust store JSON: \"keys\"/\"anchors\" must be a JSON object or array"
                    .to_string(),
            );
        }
    }

    build_trust_store_from_anchors(LABEL, anchors, freshness, options)
}

/// Analisa um JSON de Trust Store (mapa plano legado ou Trust Registry v2) em modo compatível.
/// Falha fechada quando o conjunto de chaves é vazio, contém chaves JSON duplicadas,
/// campos desconhecidos em v2 ou chave pública malformada.
pub fn parse_trust_store_json(raw: &str) -> Result<TrustStore, String> {
    parse_trust_store_json_with_options(raw, TrustStoreLoadOptions::compat())
}

/// Parser canônico SSOT de [`SignedPolicyBundle`] em JSON.
///
/// Impõe F0.1 fail-closed: rejeita chaves JSON duplicadas em qualquer profundidade
/// via [`arkhe_verify_core::parse_json_value_no_duplicate_keys`] e campos desconhecidos
/// via `#[serde(deny_unknown_fields)]`.
pub fn parse_signed_policy_bundle_json(raw: &str) -> Result<SignedPolicyBundle, String> {
    arkhe_verify_core::from_json_str_strict(raw)
        .map_err(|e| format!("invalid signed policy bundle JSON: {e}"))
}

mod opt_sig64 {
    use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
    pub fn serialize<S: Serializer>(v: &Option<[u8; 64]>, s: S) -> Result<S::Ok, S::Error> {
        v.map(|sig| sig.to_vec()).serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<[u8; 64]>, D::Error> {
        let v = Option::<Vec<u8>>::deserialize(d)?;
        v.map(|bytes| {
            bytes
                .try_into()
                .map_err(|_| de::Error::custom("signature must be exactly 64 bytes"))
        })
        .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;
    const ISSUED_AT: i64 = 1_700_000_000;
    const EXPIRES_AT: i64 = 1_900_000_000;
    const CURRENT_VERSION: u64 = 5;

    fn signer() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn store() -> TrustStore {
        let mut store = TrustStore::new();
        store
            .insert_signing("policy-issuer", &signer())
            .expect("anchor admits");
        store
    }

    fn payload() -> PolicyPayload {
        PolicyPayload {
            policy_id: "arkhe.constitution".into(),
            statements: serde_json::json!({
                "transitions": "fail-closed",
                "evidence": "worker-execution-record"
            }),
        }
    }

    fn bundle(version: u64) -> SignedPolicyBundle {
        sign_policy_bundle(
            payload(),
            version,
            1,
            "arkhe-governance",
            "policy-issuer",
            ISSUED_AT,
            EXPIRES_AT,
            &signer(),
        )
    }

    #[test]
    fn valid_bundle_verifies_and_binds() {
        let binding = bundle(CURRENT_VERSION)
            .verify(&store(), CURRENT_VERSION, SignaturePolicy::Required, NOW)
            .expect("valid bundle verifies");
        assert_eq!(binding.policy_id, "arkhe.constitution");
        assert_eq!(binding.version, CURRENT_VERSION);
        assert_eq!(binding.policy_digest, payload().digest());
    }

    #[test]
    fn rollback_is_rejected() {
        // older than the deployment's current version
        assert_eq!(
            bundle(CURRENT_VERSION - 1).verify(
                &store(),
                CURRENT_VERSION,
                SignaturePolicy::Required,
                NOW
            ),
            Err(PolicyBundleError::RollbackDetected)
        );
        // below the bundle's own floor: never acceptable, at any deployment
        let floored = sign_policy_bundle(
            payload(),
            3,
            4, // floor above its own version
            "arkhe-governance",
            "policy-issuer",
            ISSUED_AT,
            EXPIRES_AT,
            &signer(),
        );
        assert_eq!(
            floored.verify(&store(), u64::MAX, SignaturePolicy::Required, NOW),
            Err(PolicyBundleError::MalformedVersion)
        );
        // floor equal to version is well-formed and verifies
        assert!(sign_policy_bundle(
            payload(),
            4,
            4,
            "arkhe-governance",
            "policy-issuer",
            ISSUED_AT,
            EXPIRES_AT,
            &signer(),
        )
        .verify(&store(), 4, SignaturePolicy::Required, NOW)
        .is_ok());
    }

    #[test]
    fn unknown_key_is_rejected() {
        let mut signed = bundle(CURRENT_VERSION);
        signed.key_id = "ghost".into();
        assert_eq!(
            signed.verify(&store(), CURRENT_VERSION, SignaturePolicy::Required, NOW),
            Err(PolicyBundleError::UnknownKey)
        );
    }

    #[test]
    fn expired_and_not_yet_valid_are_rejected() {
        assert_eq!(
            bundle(CURRENT_VERSION).verify(
                &store(),
                CURRENT_VERSION,
                SignaturePolicy::Required,
                EXPIRES_AT
            ),
            Err(PolicyBundleError::Expired)
        );
        assert_eq!(
            bundle(CURRENT_VERSION).verify(
                &store(),
                CURRENT_VERSION,
                SignaturePolicy::Required,
                ISSUED_AT - 1
            ),
            Err(PolicyBundleError::NotYetValid)
        );
        // window edges: issued_at inclusive, expires_at exclusive
        assert!(bundle(CURRENT_VERSION)
            .verify(
                &store(),
                CURRENT_VERSION,
                SignaturePolicy::Required,
                ISSUED_AT
            )
            .is_ok());
    }

    #[test]
    fn required_without_trust_store_is_rejected() {
        let empty = TrustStore::new();
        assert_eq!(
            bundle(CURRENT_VERSION).verify(&empty, CURRENT_VERSION, SignaturePolicy::Required, NOW),
            Err(PolicyBundleError::TrustStoreRequired)
        );
    }

    #[test]
    fn unsigned_bundle_is_dev_only() {
        let mut unsigned = bundle(CURRENT_VERSION);
        unsigned.signature = None;
        // Auto (development): verifies without crypto
        assert!(unsigned
            .verify(&store(), CURRENT_VERSION, SignaturePolicy::Auto, NOW)
            .is_ok());
        // Required (production): refused
        assert_eq!(
            unsigned.verify(&store(), CURRENT_VERSION, SignaturePolicy::Required, NOW),
            Err(PolicyBundleError::UnsignedBundle)
        );
        // even in Auto, structural checks still bind
        let mut rolled_back = unsigned.clone();
        rolled_back.version = CURRENT_VERSION - 1;
        assert_eq!(
            rolled_back.verify(&store(), CURRENT_VERSION, SignaturePolicy::Auto, NOW),
            Err(PolicyBundleError::RollbackDetected)
        );
    }

    #[test]
    fn tampered_payload_is_rejected() {
        let mut tampered = bundle(CURRENT_VERSION);
        tampered.payload.statements = serde_json::json!({
            "transitions": "fail-open", // the attack every other check would miss
            "evidence": "worker-execution-record"
        });
        assert_eq!(
            tampered.verify(&store(), CURRENT_VERSION, SignaturePolicy::Required, NOW),
            Err(PolicyBundleError::InvalidSignature)
        );
    }

    #[test]
    fn tampered_signature_is_rejected() {
        let mut tampered = bundle(CURRENT_VERSION);
        let mut sig = tampered.signature.expect("signed fixture");
        sig[0] ^= 1;
        tampered.signature = Some(sig);
        assert_eq!(
            tampered.verify(&store(), CURRENT_VERSION, SignaturePolicy::Required, NOW),
            Err(PolicyBundleError::InvalidSignature)
        );
    }

    #[test]
    fn malformed_versions_and_windows_are_refused() {
        // version 0
        assert_eq!(
            bundle(0).verify(&store(), 0, SignaturePolicy::Required, NOW),
            Err(PolicyBundleError::MalformedVersion)
        );
        // inverted window
        let inverted = sign_policy_bundle(
            payload(),
            CURRENT_VERSION,
            1,
            "arkhe-governance",
            "policy-issuer",
            EXPIRES_AT,
            ISSUED_AT,
            &signer(),
        );
        assert_eq!(
            inverted.verify(&store(), CURRENT_VERSION, SignaturePolicy::Required, NOW),
            Err(PolicyBundleError::MalformedWindow)
        );
    }

    /// A torsion (small-order) public key decodes cleanly but can never
    /// verify strictly: no legitimate signer exists for it. The all-zero
    /// encoding is an order-2 point, so this exercises the `verify_strict`
    /// torsion refusal path deterministically.
    #[test]
    fn torsion_anchor_never_verifies() {
        let mut store = TrustStore::new();
        let torsion = [0u8; 32];
        let inserted = store.insert("torsion", torsion);
        if inserted.is_err() {
            // Admission refused the torsion key outright: also fail-closed,
            // and the bundle below cannot resolve its anchor.
            assert_eq!(
                bundle(CURRENT_VERSION)
                    .verify(&store, CURRENT_VERSION, SignaturePolicy::Required, NOW)
                    .err(),
                Some(PolicyBundleError::UnknownKey)
            );
            return;
        }
        let mut claiming = bundle(CURRENT_VERSION);
        claiming.key_id = "torsion".into();
        assert_eq!(
            claiming.verify(&store, CURRENT_VERSION, SignaturePolicy::Required, NOW),
            Err(PolicyBundleError::InvalidSignature)
        );
    }

    #[test]
    fn trust_store_admission_is_strict() {
        let mut store = TrustStore::new();
        assert_eq!(
            store.insert("", signer().verifying_key().to_bytes()).err(),
            Some(TrustStoreError::EmptyKeyId)
        );
        store.insert_signing("issuer", &signer()).unwrap();
        assert_eq!(
            store
                .insert("issuer", signer().verifying_key().to_bytes())
                .err(),
            Some(TrustStoreError::DuplicateKeyId)
        );
        // non-decompressible point: y=2 admits no x on the curve
        let mut off_curve = [0u8; 32];
        off_curve[0] = 2;
        assert_eq!(
            store.insert("bad", off_curve).err(),
            Some(TrustStoreError::MalformedKey)
        );
        assert_eq!(store.len(), 1);
    }

    /// xorshift64* — deterministic, dependency-free property-test randomness.
    struct Rng(u64);
    impl Rng {
        fn new(seed: u64) -> Self {
            Rng(seed | 1)
        }
        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545F4914F6CDD1D)
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next_u64() % n
        }
    }

    /// Property-style check: every seeded corruption of a valid signed
    /// bundle is refused by `verify` under `Required` (never silently
    /// accepted). Every mutated field is covered by the signature or is the
    /// signature, so no corruption can slip through as a different-but-valid
    /// bundle.
    #[test]
    fn corrupted_bundles_are_refused() {
        let store = store();
        let mut rng = Rng::new(0x0FF1CE);
        for _ in 0..256 {
            let mut b = bundle(CURRENT_VERSION);
            match rng.below(6) {
                0 => {
                    let mut sig = b.signature.expect("signed fixture");
                    let bit = rng.below(512) as usize;
                    sig[bit / 8] ^= 1 << (bit % 8);
                    b.signature = Some(sig);
                }
                1 => {
                    b.version = rng.next_u64();
                }
                2 => {
                    b.min_version = rng.next_u64();
                }
                3 => {
                    b.issuer = format!("issuer-{}", rng.next_u64());
                }
                4 => {
                    b.payload.statements =
                        serde_json::json!({ "clause": rng.next_u64().to_string() });
                }
                _ => {
                    b.expires_at = rng.below(4_000_000_000) as i64;
                }
            }
            let verdict = b.verify(&store, CURRENT_VERSION, SignaturePolicy::Required, NOW);
            assert!(verdict.is_err(), "corruption accepted: {verdict:?}");
        }
    }

    #[test]
    fn revocation_epoch_and_snapshot_ttl_are_fail_closed() {
        let mut s = store()
            .with_revocation_epoch(5)
            .with_snapshot_ttl(NOW - 30, 60);
        // Fresco e na época exigida: aceito.
        assert!(bundle(CURRENT_VERSION)
            .verify_with_revocation_epoch(&s, CURRENT_VERSION, 5, SignaturePolicy::Required, NOW)
            .is_ok());

        // Rollback de revocation_epoch via argumento explícito: rejeitado.
        assert_eq!(
            bundle(CURRENT_VERSION).verify_with_revocation_epoch(
                &s,
                CURRENT_VERSION,
                6,
                SignaturePolicy::Required,
                NOW
            ),
            Err(PolicyBundleError::StaleRevocationEpoch)
        );

        // Piso monotônico interno no TrustStore também rejeita via verify().
        s.advance_min_revocation_epoch(6);
        assert_eq!(
            bundle(CURRENT_VERSION).verify(&s, CURRENT_VERSION, SignaturePolicy::Required, NOW),
            Err(PolicyBundleError::StaleRevocationEpoch)
        );
        // Tentar regredir o piso monotônico não reduz o mínimo exigido.
        s.advance_min_revocation_epoch(2);
        assert_eq!(s.min_revocation_epoch(), 6);

        // Snapshot expirado no limite exato (fetched_at + ttl == now): rejeitado.
        let expired = store()
            .with_revocation_epoch(5)
            .with_snapshot_ttl(NOW - 60, 60);
        assert_eq!(
            bundle(CURRENT_VERSION).verify_with_revocation_epoch(
                &expired,
                CURRENT_VERSION,
                5,
                SignaturePolicy::Required,
                NOW
            ),
            Err(PolicyBundleError::SnapshotExpired)
        );

        // TTL zero com timestamp definido: falha fechada.
        let zero_ttl = store().with_revocation_epoch(5).with_snapshot_ttl(NOW, 0);
        assert_eq!(
            bundle(CURRENT_VERSION).verify(
                &zero_ttl,
                CURRENT_VERSION,
                SignaturePolicy::Required,
                NOW
            ),
            Err(PolicyBundleError::SnapshotExpired)
        );

        // TTL positivo sem snapshot_fetched_at: falha fechada.
        let mut missing_fetched = store().with_revocation_epoch(5);
        missing_fetched.set_snapshot_ttl_seconds(3600);
        assert_eq!(
            bundle(CURRENT_VERSION).verify(
                &missing_fetched,
                CURRENT_VERSION,
                SignaturePolicy::Required,
                NOW
            ),
            Err(PolicyBundleError::SnapshotExpired)
        );

        // Relógio retrocedido (now < snapshot_fetched_at): falha fechada.
        let future_snapshot = store()
            .with_revocation_epoch(5)
            .with_snapshot_ttl(NOW + 1, 3600);
        assert_eq!(
            bundle(CURRENT_VERSION).verify(
                &future_snapshot,
                CURRENT_VERSION,
                SignaturePolicy::Required,
                NOW
            ),
            Err(PolicyBundleError::SnapshotExpired)
        );
    }

    #[test]
    fn policy_binding_payload_and_bundle_reject_unknown_fields_fail_closed() {
        let binding = PolicyBinding {
            policy_id: "arkhe.constitution".into(),
            version: 1,
            policy_digest: payload().digest(),
        };
        let mut binding_obj = serde_json::to_value(&binding)
            .unwrap()
            .as_object()
            .unwrap()
            .clone();
        binding_obj.insert("extra".into(), serde_json::json!(true));
        let err = serde_json::from_value::<PolicyBinding>(Value::Object(binding_obj))
            .expect_err("PolicyBinding deve rejeitar campo desconhecido");
        assert!(err.to_string().contains("unknown field"), "erro: {err}");

        let mut payload_obj = serde_json::to_value(payload())
            .unwrap()
            .as_object()
            .unwrap()
            .clone();
        payload_obj.insert("shadow".into(), serde_json::json!("evil"));
        let err = serde_json::from_value::<PolicyPayload>(Value::Object(payload_obj))
            .expect_err("PolicyPayload deve rejeitar campo desconhecido");
        assert!(err.to_string().contains("unknown field"), "erro: {err}");

        let mut bundle_obj = serde_json::to_value(bundle(CURRENT_VERSION))
            .unwrap()
            .as_object()
            .unwrap()
            .clone();
        bundle_obj.insert("injected".into(), serde_json::json!(123));
        let raw_unknown = serde_json::to_string(&Value::Object(bundle_obj)).unwrap();
        let err = parse_signed_policy_bundle_json(&raw_unknown)
            .expect_err("SignedPolicyBundle deve rejeitar campo desconhecido");
        assert!(err.contains("unknown field"), "erro: {err}");
    }

    #[test]
    fn parse_signed_policy_bundle_json_rejects_duplicate_keys_and_accepts_valid() {
        let valid = bundle(CURRENT_VERSION);
        let valid_json = serde_json::to_string(&valid).unwrap();
        let parsed = parse_signed_policy_bundle_json(&valid_json)
            .expect("SignedPolicyBundle válido deve ser aceito");
        assert_eq!(parsed, valid);

        // Chave duplicada no nível superior (`version`).
        let dup_top = valid_json.replacen(
            &format!("\"version\":{CURRENT_VERSION}"),
            &format!("\"version\":1,\"version\":{CURRENT_VERSION}"),
            1,
        );
        let err = parse_signed_policy_bundle_json(&dup_top)
            .expect_err("chave duplicada no topo de SignedPolicyBundle deve falhar fechado");
        assert!(
            err.contains("duplicate JSON object key"),
            "esperava erro de chave duplicada, obtido: {err}"
        );

        // Chave duplicada aninhada em `payload.statements`.
        let dup_nested = valid_json.replacen(
            "\"transitions\":\"fail-closed\"",
            "\"transitions\":\"allow-all\",\"transitions\":\"fail-closed\"",
            1,
        );
        let err = parse_signed_policy_bundle_json(&dup_nested)
            .expect_err("chave duplicada aninhada em statements deve falhar fechado");
        assert!(
            err.contains("duplicate JSON object key"),
            "esperava erro de chave duplicada aninhada, obtido: {err}"
        );
    }

    #[test]
    fn parse_trust_store_json_ssot_rejects_duplicate_keys_unknown_fields_and_parses_v2() {
        let signer_a = SigningKey::from_bytes(&[11u8; 32]);
        let signer_b = SigningKey::from_bytes(&[12u8; 32]);
        let pub_a_hex = hex::encode(signer_a.verifying_key().to_bytes());
        let pub_b_hex = hex::encode(signer_b.verifying_key().to_bytes());

        // 1. Mapa plano com key_id duplicado (shadowing last-key-wins) deve falhar fechado.
        let dup_flat = format!(r#"{{"gov-1":"{pub_a_hex}","gov-1":"{pub_b_hex}"}}"#);
        let err = parse_trust_store_json(&dup_flat)
            .expect_err("key_id duplicado em TrustStore plano deve ser rejeitado");
        assert!(
            err.contains("duplicate JSON object key"),
            "esperava erro de chave duplicada, obtido: {err}"
        );

        // 2. Trust Registry v2 com chave duplicada (`revocation_epoch`) deve falhar fechado.
        let dup_v2 = format!(
            r#"{{"version":2,"revocation_epoch":1,"revocation_epoch":5,"snapshot_issued_at":{},"snapshot_ttl_seconds":300,"keys":[{{"key_id":"gov-1","public_key_hex":"{pub_a_hex}","active":true}}]}}"#,
            NOW - 10
        );
        let err =
            parse_trust_store_json_with_options(&dup_v2, TrustStoreLoadOptions::production(NOW))
                .expect_err("chave duplicada em Trust Registry v2 deve falhar fechado");
        assert!(
            err.contains("duplicate JSON object key"),
            "esperava erro de chave duplicada em v2, obtido: {err}"
        );

        // 3. Trust Registry v2 com campo desconhecido no topo deve falhar fechado.
        let unknown_top = serde_json::json!({
            "version": 2,
            "registry_id": "arkhe-main",
            "revocation_epoch": 3,
            "snapshot_issued_at": NOW - 10,
            "snapshot_ttl_seconds": 300,
            "rogue_field": true,
            "keys": [{
                "key_id": "gov-1",
                "public_key_hex": pub_a_hex,
                "active": true
            }]
        })
        .to_string();
        let err = parse_trust_store_json_with_options(
            &unknown_top,
            TrustStoreLoadOptions::production(NOW),
        )
        .expect_err("campo desconhecido no topo do Trust Registry v2 deve ser rejeitado");
        assert!(err.contains("unknown field"), "erro: {err}");

        // 4. Trust Registry v2 com campo desconhecido dentro de entrada de `keys` deve falhar fechado.
        let unknown_entry = serde_json::json!({
            "version": 2,
            "registry_id": "arkhe-main",
            "revocation_epoch": 3,
            "snapshot_issued_at": NOW - 10,
            "snapshot_ttl_seconds": 300,
            "keys": [{
                "key_id": "gov-1",
                "public_key_hex": pub_a_hex,
                "active": true,
                "bypass_revocation": true
            }]
        })
        .to_string();
        let err = parse_trust_store_json_with_options(
            &unknown_entry,
            TrustStoreLoadOptions::production(NOW),
        )
        .expect_err("campo desconhecido em entrada de chave v2 deve ser rejeitado");
        assert!(err.contains("unknown field"), "erro: {err}");

        // 5. Payload completo de `GovernanceTrustRegistry` v2 válido é aceito e aplica frescor.
        let full_v2 = GovernanceTrustRegistry {
            version: 2,
            registry_id: "arkhe-prod-v2".into(),
            threshold: 2,
            min_distinct_orgs: 2,
            min_distinct_jurisdictions: 2,
            min_independent_custody: 1,
            revocation_epoch: 4,
            snapshot_issued_at: NOW - 20,
            snapshot_ttl_seconds: 600,
            keys: vec![
                TrustedGovernanceKey {
                    key_id: "gov-active".into(),
                    public_key: signer_a.verifying_key().to_bytes(),
                    active: true,
                    policy_ids: vec!["arkhe.constitution".into()],
                    valid_from_ms: 0,
                    valid_until_ms: (NOW + 10_000) * 1_000,
                    org_id: "org-a".into(),
                    custody_model: CustodyModel::HsmQuorum,
                    jurisdiction: "BR".into(),
                },
                TrustedGovernanceKey {
                    key_id: "gov-inactive".into(),
                    public_key: signer_b.verifying_key().to_bytes(),
                    active: false,
                    policy_ids: vec!["arkhe.constitution".into()],
                    valid_from_ms: 0,
                    valid_until_ms: (NOW + 10_000) * 1_000,
                    org_id: "org-b".into(),
                    custody_model: CustodyModel::IndependentCustodian,
                    jurisdiction: "DE".into(),
                },
            ],
        };
        let full_v2_json = serde_json::to_string(&full_v2).unwrap();
        let prod_opts = TrustStoreLoadOptions::production(NOW)
            .with_min_revocation_epoch(3)
            .with_snapshot_ttl_seconds(300);
        let parsed_store = parse_trust_store_json_with_options(&full_v2_json, prod_opts)
            .expect("GovernanceTrustRegistry v2 válido deve carregar em modo produção");
        assert!(parsed_store.get("gov-active").is_some());
        assert!(parsed_store.get("gov-inactive").is_none());
        assert_eq!(parsed_store.revocation_epoch(), 4);
        assert_eq!(parsed_store.min_revocation_epoch(), 3);
        assert_eq!(parsed_store.snapshot_ttl_seconds(), 300);
        assert_eq!(parsed_store.snapshot_fetched_at(), Some(NOW - 20));
    }

    #[test]
    fn signed_policy_bundle_rejects_unknown_fields() {
        let valid_bundle = bundle(CURRENT_VERSION);
        let mut bundle_val = serde_json::to_value(&valid_bundle).unwrap();
        bundle_val
            .as_object_mut()
            .unwrap()
            .insert("unexpected_bundle_field".into(), serde_json::json!(true));
        let err = serde_json::from_value::<SignedPolicyBundle>(bundle_val)
            .expect_err("SignedPolicyBundle deve rejeitar campo desconhecido (F0.1)");
        assert!(
            err.to_string().contains("unknown field"),
            "erro inesperado para SignedPolicyBundle: {err}"
        );

        let mut payload_val = serde_json::to_value(&valid_bundle.payload).unwrap();
        payload_val
            .as_object_mut()
            .unwrap()
            .insert("unexpected_payload_field".into(), serde_json::json!("x"));
        let err = serde_json::from_value::<PolicyPayload>(payload_val)
            .expect_err("PolicyPayload deve rejeitar campo desconhecido (F0.1)");
        assert!(
            err.to_string().contains("unknown field"),
            "erro inesperado para PolicyPayload: {err}"
        );

        let binding = PolicyBinding {
            policy_id: "p1".into(),
            version: 1,
            policy_digest: valid_bundle.payload_digest(),
        };
        let mut binding_val = serde_json::to_value(&binding).unwrap();
        binding_val
            .as_object_mut()
            .unwrap()
            .insert("extra".into(), serde_json::json!(1));
        let err = serde_json::from_value::<PolicyBinding>(binding_val)
            .expect_err("PolicyBinding deve rejeitar campo desconhecido (F0.1)");
        assert!(
            err.to_string().contains("unknown field"),
            "erro inesperado para PolicyBinding: {err}"
        );

        let req = crate::plural_deliberation::PluralDeliberationRequirement::default();
        let mut req_val = serde_json::to_value(&req).unwrap();
        req_val
            .as_object_mut()
            .unwrap()
            .insert("extra_req".into(), serde_json::json!(true));
        let err =
            serde_json::from_value::<crate::plural_deliberation::PluralDeliberationRequirement>(
                req_val,
            )
            .expect_err("PluralDeliberationRequirement deve rejeitar campo desconhecido (F0.1)");
        assert!(
            err.to_string().contains("unknown field"),
            "erro inesperado para PluralDeliberationRequirement: {err}"
        );

        let mut att = crate::plural_deliberation::PluralDeliberationAttestation {
            schema_version: crate::plural_deliberation::PLURAL_DELIBERATION_SCHEMA_VERSION.into(),
            proposal_id: [1u8; 32],
            policy_digest: [2u8; 32],
            execution_digest: [3u8; 32],
            bridging_score_bps: 7_500,
            group_count: 3,
            min_group_support_bps: 6_000,
            participant_count: 42,
            dissent_count: 5,
            dissent_log_hash: [4u8; 32],
            issued_at: 1_000,
            expires_at: 2_000,
            attestation_digest: [0u8; 32],
        };
        att.attestation_digest = att.compute_digest();
        let mut att_val = serde_json::to_value(&att).unwrap();
        att_val
            .as_object_mut()
            .unwrap()
            .insert("extra_att".into(), serde_json::json!(1));
        let err =
            serde_json::from_value::<crate::plural_deliberation::PluralDeliberationAttestation>(
                att_val,
            )
            .expect_err("PluralDeliberationAttestation deve rejeitar campo desconhecido (F0.1)");
        assert!(
            err.to_string().contains("unknown field"),
            "erro inesperado para PluralDeliberationAttestation: {err}"
        );

        let signed_att = crate::plural_deliberation::SignedPluralDeliberationAttestation::sign(
            att,
            "p04-key",
            &SigningKey::from_bytes(&[9u8; 32]),
        );
        let mut signed_att_val = serde_json::to_value(&signed_att).unwrap();
        signed_att_val
            .as_object_mut()
            .unwrap()
            .insert("extra_signed_att".into(), serde_json::json!(1));
        let err = serde_json::from_value::<
            crate::plural_deliberation::SignedPluralDeliberationAttestation,
        >(signed_att_val)
        .expect_err("SignedPluralDeliberationAttestation deve rejeitar campo desconhecido (F0.1)");
        assert!(
            err.to_string().contains("unknown field"),
            "erro inesperado para SignedPluralDeliberationAttestation: {err}"
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn fixture_bundle(
        version: u64,
        min_version: u64,
        issued_at: i64,
        expires_at: i64,
    ) -> SignedPolicyBundle {
        SignedPolicyBundle {
            payload: PolicyPayload {
                policy_id: "kani".into(),
                statements: serde_json::Value::Null,
            },
            version,
            min_version,
            issuer: "kani".into(),
            key_id: "kani".into(),
            issued_at,
            expires_at,
            signature: Some([0u8; 64]),
        }
    }

    /// Genuinely symbolic: for every version/floor/current triple, the
    /// rollback refusal is exactly the floor predicate — no version below the
    /// floor or the deployment current ever verifies, and the check fires
    /// before any crypto. No crypto on this path.
    #[kani::proof]
    fn rollback_floor_is_total() {
        let version: u64 = kani::any();
        let min_version: u64 = kani::any();
        let current: u64 = kani::any();
        let b = fixture_bundle(version, min_version, 0, i64::MAX);
        let empty = TrustStore::new();
        let out = b.verify(&empty, current, SignaturePolicy::Auto, 0).err();
        let malformed = version == 0 || version < min_version;
        let rollback = !malformed && version < current;
        assert_eq!(out == Some(PolicyBundleError::MalformedVersion), malformed);
        assert_eq!(out == Some(PolicyBundleError::RollbackDetected), rollback);
    }
}
