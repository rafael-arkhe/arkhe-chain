//! Contrato canônico do `GovernanceAuthoritySnapshot` da Camada 0 (SSOT Rust ↔ Python).
//!
//! Define a interface imutável de autoridade emitida a partir de `Constitution` + `Mandate` +
//! `SignedPolicyBundle` e do estado do `GlobalKillSwitch` via [`KillSwitchStateProvider`].

use arkhe_core::work::WorkIntent;
use arkhe_core::workload_identity::{
    SessionIdentityBinding, WorkloadIdentity, WorkloadIdentityError,
};
use arkhe_core::{CanonicalEncode, Digest32};
use ed25519_dalek::{Signature, Signer, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::mandate::{
    mandate_within_constitution, validate_jurisdictions, Ceilings, Constitution, Mandate,
    MandateError,
};
use crate::policy_bundle::{PolicyBundleError, SignaturePolicy, SignedPolicyBundle, TrustStore};
use crate::PolicyBinding;

/// Schema canônico do snapshot de autoridade da Camada 0.
pub const GOVERNANCE_AUTHORITY_SNAPSHOT_SCHEMA: &str = "arkhe.governance.authority_snapshot/1";

/// Domínio criptográfico canônico usado na assinatura Ed25519 do [`GovernanceAuthoritySnapshot`].
pub const GOVERNANCE_AUTHORITY_SNAPSHOT_DOMAIN: &[u8] = b"AKG:GOVERNANCE:AUTHORITY-SNAPSHOT:v1\0";

/// Domínio criptográfico para derivação do `policy_digest` canônico do snapshot.
pub const GOVERNANCE_AUTHORITY_POLICY_DIGEST_DOMAIN: &[u8] =
    b"AKG:GOVERNANCE:AUTHORITY-POLICY-DIGEST:v1\0";

/// Estado observado do `GlobalKillSwitch` utilizado na emissão/verificação de autoridade.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KillSwitchStatus {
    /// Indica se o kill switch global está engajado (`true` = bloqueio imediato fail-closed).
    pub engaged: bool,
    /// Época monotônica persistida do kill switch global.
    pub epoch: u64,
}

/// Contrato de leitura do estado do `GlobalKillSwitch` (fail-closed quando indisponível).
pub trait KillSwitchStateProvider: Send + Sync {
    /// Consulta o estado atual e a época persistida do kill switch global.
    fn kill_switch_status(&self) -> Result<KillSwitchStatus, String>;
}

/// Erros determinísticos fail-closed na emissão e verificação de [`GovernanceAuthoritySnapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthoritySnapshotError {
    /// Falha na autenticação do `SignedPolicyBundle` constitucional.
    ConstitutionBundle(PolicyBundleError),
    /// Falha na autenticação do `SignedPolicyBundle` do mandato.
    MandateBundle(PolicyBundleError),
    /// Falha ao interpretar o payload da `Constitution`.
    ConstitutionSchema(String),
    /// Falha ao interpretar o payload do `Mandate`.
    MandateSchema(String),
    /// Violação de contenção entre `Mandate` e `Constitution` (ex.: alargamento de escopo/teto).
    MandateContainment(MandateError),
    /// Estado do `GlobalKillSwitch` indisponível ou corrompido (fail-closed).
    KillSwitchUnavailable(String),
    /// `GlobalKillSwitch` engajado na época informada.
    KillSwitchEngaged { epoch: u64 },
    /// Vínculo de identidade de workload/sessão inválido ou divergente.
    InvalidWorkloadIdentity(WorkloadIdentityError),
    /// Schema do snapshot incompatível com [`GOVERNANCE_AUTHORITY_SNAPSHOT_SCHEMA`].
    SchemaMismatch {
        expected: &'static str,
        found: String,
    },
    /// `policy_digest` divergente do valor recomputado deterministicamente.
    PolicyDigestMismatch { expected: String, found: String },
    /// Janela temporal malformada (`issued_at >= expires_at`).
    MalformedWindow,
    /// Snapshot ainda não válido (`now < issued_at`).
    NotYetValid,
    /// Snapshot expirado (`now >= expires_at`).
    Expired,
    /// Política exige trust store não vazio.
    TrustStoreRequired,
    /// Falha de frescor do `TrustStore` (`revocation_epoch` obsoleto ou `snapshot_ttl_seconds` expirado).
    TrustStoreFreshness(PolicyBundleError),
    /// Chave de desenvolvimento proibida em produção.
    DevKeyForbiddenInProduction,
    /// Snapshot sem assinatura Ed25519 sob postura `SignaturePolicy::Required`.
    UnsignedSnapshot,
    /// `key_id` não encontrado no `TrustStore`.
    UnknownSignerKey(String),
    /// Assinatura Ed25519 inválida ou malformada.
    InvalidSignature,
    /// Jurisdição alvo da intenção não pertence às jurisdições autorizadas pelo snapshot.
    JurisdictionNotPermitted(String),
}

impl crate::P2CanonicalError for AuthoritySnapshotError {
    fn p2_canonical_code(&self) -> crate::P2CanonicalErrorCode {
        match self {
            Self::KillSwitchEngaged { .. } | Self::Expired => {
                crate::P2CanonicalErrorCode::RevokedAtUse
            }
            Self::TrustStoreFreshness(err)
            | Self::ConstitutionBundle(err)
            | Self::MandateBundle(err) => err.p2_canonical_code(),
            Self::MandateContainment(err) => err.p2_canonical_code(),
            Self::DevKeyForbiddenInProduction
            | Self::UnsignedSnapshot
            | Self::JurisdictionNotPermitted(_) => crate::P2CanonicalErrorCode::BypassAttemptDenied,
            Self::ConstitutionSchema(_)
            | Self::MandateSchema(_)
            | Self::KillSwitchUnavailable(_)
            | Self::InvalidWorkloadIdentity(_)
            | Self::SchemaMismatch { .. }
            | Self::PolicyDigestMismatch { .. }
            | Self::MalformedWindow
            | Self::NotYetValid
            | Self::TrustStoreRequired
            | Self::UnknownSignerKey(_)
            | Self::InvalidSignature => crate::P2CanonicalErrorCode::TargetAuthRejected,
        }
    }
}

/// Snapshot canônico e assinado da autoridade raiz da Camada 0 (SSOT Rust ↔ Python).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GovernanceAuthoritySnapshot {
    pub schema: String,
    pub policy_id: String,
    pub version: u64,
    /// Digest canônico `blake3:<64hex>` da política efetiva derivada de Constitution + Mandate.
    pub policy_digest: String,
    /// Digest canônico `blake3:<64hex>` do payload da `Constitution`.
    pub constitution_digest: String,
    /// Digest canônico `blake3:<64hex>` do payload do `Mandate`.
    pub mandate_digest: String,
    /// Efeitos efetivamente permitidos (sempre subconjunto da `Constitution` e disjunto de `reserved_decisions`).
    pub allowed_effects: Vec<String>,
    /// Decisões reservadas ao fundador que nunca podem ser delegadas.
    pub reserved_decisions: Vec<String>,
    /// Tetos financeiros efetivos (nunca superiores aos da `Constitution`).
    pub ceilings: Ceilings,
    /// Jurisdições ISO-3166-1 alpha-2 efetivamente autorizadas (sempre subconjunto não vazio da `Constitution` e do `Mandate`).
    pub jurisdictions: Vec<String>,
    /// Época monotônica persistida do `GlobalKillSwitch` no instante da emissão.
    pub kill_switch_epoch: u64,
    /// Estado do `GlobalKillSwitch` no instante da emissão.
    pub kill_switch_engaged: bool,
    pub issuer: String,
    pub key_id: String,
    pub issued_at: i64,
    pub expires_at: i64,
    /// Vínculo imutável opcional de identidade da sessão/workload (`agent_id`, `run_id`, `model_version`, `workload_commit_digest`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_identity: Option<SessionIdentityBinding>,
    /// Assinatura Ed25519 em hexadecimal minúsculo (128 caracteres) sobre os bytes canônicos do snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_hex: Option<String>,
}

impl CanonicalEncode for GovernanceAuthoritySnapshot {
    const DOMAIN_OBJECT: &'static [u8] = GOVERNANCE_AUTHORITY_SNAPSHOT_DOMAIN;

    fn unsigned_projection(&self) -> Value {
        json!({
            "schema": self.schema,
            "policy_id": self.policy_id,
            "version": self.version,
            "policy_digest": self.policy_digest,
            "constitution_digest": self.constitution_digest,
            "mandate_digest": self.mandate_digest,
            "allowed_effects": self.allowed_effects,
            "reserved_decisions": self.reserved_decisions,
            "ceilings": self.ceilings,
            "jurisdictions": self.jurisdictions,
            "kill_switch_epoch": self.kill_switch_epoch,
            "kill_switch_engaged": self.kill_switch_engaged,
            "issuer": self.issuer,
            "key_id": self.key_id,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "session_identity": self.session_identity,
        })
    }
}

/// Calcula deterministicamente o `policy_digest` (`blake3:<64hex>`) a partir dos campos de autoridade.
#[allow(clippy::too_many_arguments)]
pub fn compute_authority_policy_digest(
    constitution_digest: &str,
    mandate_digest: &str,
    allowed_effects: &[String],
    reserved_decisions: &[String],
    ceilings: &Ceilings,
    jurisdictions: &[String],
    kill_switch_epoch: u64,
    kill_switch_engaged: bool,
    session_identity: Option<&SessionIdentityBinding>,
) -> String {
    let mut sorted_effects = allowed_effects.to_vec();
    sorted_effects.sort();
    let mut sorted_reserved = reserved_decisions.to_vec();
    sorted_reserved.sort();
    let mut sorted_jurisdictions = jurisdictions.to_vec();
    sorted_jurisdictions.sort();
    sorted_jurisdictions.dedup();
    let payload = json!({
        "constitution_digest": constitution_digest,
        "mandate_digest": mandate_digest,
        "allowed_effects": sorted_effects,
        "reserved_decisions": sorted_reserved,
        "ceilings": ceilings,
        "jurisdictions": sorted_jurisdictions,
        "kill_switch_epoch": kill_switch_epoch,
        "kill_switch_engaged": kill_switch_engaged,
        "session_identity": session_identity,
    });
    let canonical = arkhe_core::canonical::encode_value(&payload);
    format!(
        "blake3:{}",
        Digest32::blake3(GOVERNANCE_AUTHORITY_POLICY_DIGEST_DOMAIN, &canonical).to_hex()
    )
}

fn parse_blake3_digest(prefixed: &str) -> Option<Digest32> {
    let hex_part = prefixed.strip_prefix("blake3:")?;
    if hex_part.len() != 64
        || !hex_part
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let bytes = hex::decode(hex_part).ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    Some(Digest32(arr))
}

impl GovernanceAuthoritySnapshot {
    /// Emite e assina um [`GovernanceAuthoritySnapshot`] canônico da Camada 0 a partir de
    /// `Constitution` + `Mandate` (`SignedPolicyBundle`), garantindo que o `Mandate` nunca
    /// alargue efeitos, decisões reservadas, tetos ou janela definidos na `Constitution`.
    #[allow(clippy::too_many_arguments)]
    pub fn emit(
        constitution_bundle: &SignedPolicyBundle,
        mandate_bundle: &SignedPolicyBundle,
        trust_store: &TrustStore,
        min_constitution_version: u64,
        min_mandate_version: u64,
        signature_policy: SignaturePolicy,
        kill_switch_provider: &dyn KillSwitchStateProvider,
        session_identity: Option<SessionIdentityBinding>,
        workload_identity: Option<&WorkloadIdentity>,
        issuer: &str,
        key_id: &str,
        signer: &SigningKey,
        now: i64,
    ) -> Result<Self, AuthoritySnapshotError> {
        let constitution_binding = constitution_bundle
            .verify(trust_store, min_constitution_version, signature_policy, now)
            .map_err(AuthoritySnapshotError::ConstitutionBundle)?;
        let constitution: Constitution =
            serde_json::from_value(constitution_bundle.payload.statements.clone())
                .map_err(|e| AuthoritySnapshotError::ConstitutionSchema(e.to_string()))?;
        constitution
            .validate()
            .map_err(AuthoritySnapshotError::MandateContainment)?;
        let constitution_digest = format!("blake3:{}", constitution_binding.policy_digest.to_hex());

        let mandate_binding = mandate_bundle
            .verify(trust_store, min_mandate_version, signature_policy, now)
            .map_err(AuthoritySnapshotError::MandateBundle)?;
        let mandate: Mandate = serde_json::from_value(mandate_bundle.payload.statements.clone())
            .map_err(|e| AuthoritySnapshotError::MandateSchema(e.to_string()))?;
        mandate_within_constitution(
            &constitution,
            &constitution_digest,
            &mandate,
            mandate_bundle.issued_at,
            mandate_bundle.expires_at,
        )
        .map_err(AuthoritySnapshotError::MandateContainment)?;
        let mandate_digest = format!("blake3:{}", mandate_binding.policy_digest.to_hex());

        let ks_status = kill_switch_provider
            .kill_switch_status()
            .map_err(AuthoritySnapshotError::KillSwitchUnavailable)?;

        match (&session_identity, workload_identity) {
            (Some(binding), Some(workload)) => {
                binding
                    .verify_against_workload(workload)
                    .map_err(AuthoritySnapshotError::InvalidWorkloadIdentity)?;
            }
            (Some(binding), None) => {
                binding
                    .validate()
                    .map_err(AuthoritySnapshotError::InvalidWorkloadIdentity)?;
            }
            (None, Some(_)) => {
                return Err(AuthoritySnapshotError::InvalidWorkloadIdentity(
                    WorkloadIdentityError::MissingSessionIdentityBinding,
                ));
            }
            (None, None) => {}
        }

        let issued_at = constitution_bundle.issued_at.max(mandate_bundle.issued_at);
        let expires_at = constitution_bundle
            .expires_at
            .min(mandate_bundle.expires_at);
        if issued_at >= expires_at {
            return Err(AuthoritySnapshotError::MalformedWindow);
        }

        let mut jurisdictions = mandate.jurisdictions;
        jurisdictions.sort();
        jurisdictions.dedup();

        let policy_digest = compute_authority_policy_digest(
            &constitution_digest,
            &mandate_digest,
            &mandate.effects,
            &constitution.reserved,
            &mandate.ceilings,
            &jurisdictions,
            ks_status.epoch,
            ks_status.engaged,
            session_identity.as_ref(),
        );

        let mut snapshot = Self {
            schema: GOVERNANCE_AUTHORITY_SNAPSHOT_SCHEMA.to_owned(),
            policy_id: mandate_bundle.payload.policy_id.clone(),
            version: mandate_bundle.version,
            policy_digest,
            constitution_digest,
            mandate_digest,
            allowed_effects: mandate.effects,
            reserved_decisions: constitution.reserved,
            ceilings: mandate.ceilings,
            jurisdictions,
            kill_switch_epoch: ks_status.epoch,
            kill_switch_engaged: ks_status.engaged,
            issuer: issuer.to_owned(),
            key_id: key_id.to_owned(),
            issued_at,
            expires_at,
            session_identity,
            signature_hex: None,
        };
        let sig = signer.sign(&snapshot.canonical_bytes());
        snapshot.signature_hex = Some(hex::encode(sig.to_bytes()));
        Ok(snapshot)
    }

    /// Verifica integridade estrutural, digests, janela temporal, identidade e assinatura Ed25519
    /// sem exigir `kill_switch_engaged == false` (útil para inspeção de snapshots revogados),
    /// delegando o piso de `revocation_epoch` para `trust_store.min_revocation_epoch()`.
    pub fn verify_integrity(
        &self,
        trust_store: &TrustStore,
        signature_policy: SignaturePolicy,
        now: i64,
    ) -> Result<PolicyBinding, AuthoritySnapshotError> {
        self.verify_integrity_with_revocation_epoch(
            trust_store,
            trust_store.min_revocation_epoch(),
            signature_policy,
            now,
        )
    }

    /// Verifica integridade estrutural, frescor do `TrustStore` contra `min_revocation_epoch`,
    /// digests, janela temporal, identidade e assinatura Ed25519 sem exigir
    /// `kill_switch_engaged == false`.
    pub fn verify_integrity_with_revocation_epoch(
        &self,
        trust_store: &TrustStore,
        min_revocation_epoch: u64,
        signature_policy: SignaturePolicy,
        now: i64,
    ) -> Result<PolicyBinding, AuthoritySnapshotError> {
        if signature_policy == SignaturePolicy::Required && trust_store.is_empty() {
            return Err(AuthoritySnapshotError::TrustStoreRequired);
        }
        trust_store
            .check_freshness(min_revocation_epoch, now)
            .map_err(AuthoritySnapshotError::TrustStoreFreshness)?;
        if signature_policy == SignaturePolicy::Required
            && self.key_id.contains("NOT-FOR-PRODUCTION")
        {
            return Err(AuthoritySnapshotError::DevKeyForbiddenInProduction);
        }
        if self.schema != GOVERNANCE_AUTHORITY_SNAPSHOT_SCHEMA {
            return Err(AuthoritySnapshotError::SchemaMismatch {
                expected: GOVERNANCE_AUTHORITY_SNAPSHOT_SCHEMA,
                found: self.schema.clone(),
            });
        }
        if self.allowed_effects.is_empty() {
            return Err(AuthoritySnapshotError::MandateContainment(
                MandateError::EmptyScope,
            ));
        }
        for effect in &self.allowed_effects {
            if self.reserved_decisions.iter().any(|r| r == effect) {
                return Err(AuthoritySnapshotError::MandateContainment(
                    MandateError::ReservedDecisionDelegated(effect.clone()),
                ));
            }
        }
        validate_jurisdictions(&self.jurisdictions)
            .map_err(AuthoritySnapshotError::MandateContainment)?;
        if self.issued_at >= self.expires_at {
            return Err(AuthoritySnapshotError::MalformedWindow);
        }
        if now < self.issued_at {
            return Err(AuthoritySnapshotError::NotYetValid);
        }
        if now >= self.expires_at {
            return Err(AuthoritySnapshotError::Expired);
        }
        if let Some(ref binding) = self.session_identity {
            binding
                .validate()
                .map_err(AuthoritySnapshotError::InvalidWorkloadIdentity)?;
        }
        let expected_policy_digest = compute_authority_policy_digest(
            &self.constitution_digest,
            &self.mandate_digest,
            &self.allowed_effects,
            &self.reserved_decisions,
            &self.ceilings,
            &self.jurisdictions,
            self.kill_switch_epoch,
            self.kill_switch_engaged,
            self.session_identity.as_ref(),
        );
        if self.policy_digest != expected_policy_digest {
            return Err(AuthoritySnapshotError::PolicyDigestMismatch {
                expected: expected_policy_digest,
                found: self.policy_digest.clone(),
            });
        }
        let digest32 = parse_blake3_digest(&self.policy_digest).ok_or_else(|| {
            AuthoritySnapshotError::PolicyDigestMismatch {
                expected: expected_policy_digest,
                found: self.policy_digest.clone(),
            }
        })?;
        match &self.signature_hex {
            None => {
                if signature_policy == SignaturePolicy::Required {
                    return Err(AuthoritySnapshotError::UnsignedSnapshot);
                }
            }
            Some(sig_hex) => {
                let sig_bytes =
                    hex::decode(sig_hex).map_err(|_| AuthoritySnapshotError::InvalidSignature)?;
                let sig_arr: [u8; 64] = sig_bytes
                    .try_into()
                    .map_err(|_| AuthoritySnapshotError::InvalidSignature)?;
                let key = trust_store
                    .get(&self.key_id)
                    .ok_or_else(|| AuthoritySnapshotError::UnknownSignerKey(self.key_id.clone()))?;
                key.verify_strict(&self.canonical_bytes(), &Signature::from_bytes(&sig_arr))
                    .map_err(|_| AuthoritySnapshotError::InvalidSignature)?;
            }
        }
        Ok(PolicyBinding {
            policy_id: self.policy_id.clone(),
            version: self.version,
            policy_digest: digest32,
        })
    }

    /// Verifica integridade, assinatura e exige `kill_switch_engaged == false` (fail-closed).
    pub fn verify(
        &self,
        trust_store: &TrustStore,
        signature_policy: SignaturePolicy,
        now: i64,
    ) -> Result<PolicyBinding, AuthoritySnapshotError> {
        let binding = self.verify_integrity(trust_store, signature_policy, now)?;
        if self.kill_switch_engaged {
            return Err(AuthoritySnapshotError::KillSwitchEngaged {
                epoch: self.kill_switch_epoch,
            });
        }
        Ok(binding)
    }

    /// Verifica o snapshot, a jurisdição alvo e o vínculo imutável de identidade entre
    /// `WorkloadIdentity`, `SessionIdentityBinding` e `WorkIntent`.
    pub fn verify_for_intent(
        &self,
        intent: &WorkIntent,
        workload: &WorkloadIdentity,
        jurisdiction: &str,
        trust_store: &TrustStore,
        signature_policy: SignaturePolicy,
        now: i64,
    ) -> Result<PolicyBinding, AuthoritySnapshotError> {
        let policy_binding = self.verify(trust_store, signature_policy, now)?;
        if !self
            .jurisdictions
            .iter()
            .any(|permitted| permitted == jurisdiction)
        {
            return Err(AuthoritySnapshotError::JurisdictionNotPermitted(
                jurisdiction.to_owned(),
            ));
        }
        let Some(ref session_binding) = self.session_identity else {
            return Err(AuthoritySnapshotError::InvalidWorkloadIdentity(
                WorkloadIdentityError::MissingSessionIdentityBinding,
            ));
        };
        session_binding
            .verify_against_workload(workload)
            .map_err(AuthoritySnapshotError::InvalidWorkloadIdentity)?;
        intent
            .verify_session_identity(session_binding)
            .map_err(AuthoritySnapshotError::InvalidWorkloadIdentity)?;
        Ok(policy_binding)
    }
}
