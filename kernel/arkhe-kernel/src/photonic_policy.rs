//! Adaptador `PhotonicPolicyBundleView` e sink fail-closed `PhotonicFinalitySink`
//! para o schema dedicado `arkhe.photonic.policy/1`.
//!
//! Mantém `SignedPolicyStatements` de `active_policy.rs` intacto enquanto exige
//! verificação criptográfica via `SignedPolicyBundle::verify(..., SignaturePolicy::Required, now)`
//! e aplicação dos 8/8 gates fotônicos antes da finalidade.

use arkhe_core::{
    photonic::{
        PhotonicExecutionReceipt, PhotonicIetfProfile, PhotonicPolicyRules, PhotonicRevocationState,
    },
    CanonicalEncode, Digest32,
};
use arkhe_governance::{
    policy_bundle::{PolicyBundleError, SignaturePolicy, SignedPolicyBundle, TrustStore},
    PolicyBinding,
};
use ed25519_dalek::{Signature, Signer, SigningKey};
use thiserror::Error;

/// Erros determinísticos dos 8 gates de finalidade fotônica (fail-closed).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PhotonicFinalityError {
    /// Gate 1: falha na verificação do `SignedPolicyBundle` (`SignaturePolicy::Required`).
    #[error("bundle de política fotônica rejeitado: {0:?}")]
    PolicyBundleRejected(PolicyBundleError),
    /// Gate 1: schema ou invariantes de `PhotonicPolicyRules` inválidos.
    #[error("regras de política fotônica inválidas: {0}")]
    InvalidPolicyRules(String),
    /// Gate 1: divergência de `PolicyBinding` na revalidação em tempo de execução.
    #[error("policy binding não corresponde ao bundle fotônico ativo")]
    PolicyBindingMismatch,
    /// Gate 1: `policy_epoch` do recibo não corresponde à época da política ativa.
    #[error("policy_epoch divergente: esperado {expected}, recebido {actual}")]
    PolicyEpochMismatch { expected: u64, actual: u64 },
    /// Gate 2: `TrustStore` de recibos vazio ou chave de desenvolvimento proibida.
    #[error("trust store de recibos fotônicos inválido: {0}")]
    ReceiptTrustStoreInvalid(String),
    /// Gate 2: recibo sem assinatura Ed25519.
    #[error("recibo fotônico sem assinatura obrigatória")]
    MissingReceiptSignature,
    /// Gate 2: `key_id` do recibo não encontrado no `TrustStore`.
    #[error("chave do recibo fotônico desconhecida: {0}")]
    UnknownReceiptKey(String),
    /// Gate 2: assinatura Ed25519 do recibo falhou em `verify_strict`.
    #[error("assinatura do recibo fotônico inválida")]
    InvalidReceiptSignature,
    /// Gate 3: janela temporal malformada, ainda não válida, expirada ou fora do limite de frescor.
    #[error("frescor do recibo fotônico rejeitado: {0}")]
    FreshnessRejected(String),
    /// Gate 4: dispositivo ou recibo em estado revogado ou desconhecido.
    #[error("estado de revogação fotônica rejeitado: {0}")]
    RevocationRejected(String),
    /// Gate 5: tenant fora da allowlist da política assinada.
    #[error("tenant fotônico não autorizado: {0}")]
    TenantNotAllowed(String),
    /// Gate 6: classe de dados fora da allowlist da política assinada.
    #[error("data_class fotônica não autorizada: {0}")]
    DataClassNotAllowed(String),
    /// Gate 7: potência medida fora do limite `power_bound_mw`.
    #[error(
        "limite de potência excedido ou inválido: medido {measured_mw} mW, limite {bound_mw} mW"
    )]
    PowerBoundExceeded { measured_mw: u32, bound_mw: u32 },
    /// Gate 7: temperatura medida acima do limite `thermal_bound_c`.
    #[error("limite térmico excedido: medido {measured_c} °C, limite {bound_c} °C")]
    ThermalBoundExceeded { measured_c: i32, bound_c: i32 },
    /// Gate 8: perfil IETF fora da allowlist da política assinada.
    #[error("perfil IETF não autorizado: {0:?}")]
    IetfProfileNotAllowed(PhotonicIetfProfile),
    /// Proteção contra replay de recibo já finalizado.
    #[error("recibo fotônico duplicado (replay rejeitado): {0}")]
    DuplicateReceipt(Digest32),
}

/// Registro imutável emitido pelo [`PhotonicFinalitySink`] após aprovação nos 8/8 gates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhotonicFinalityRecord {
    pub receipt_digest: Digest32,
    pub policy_binding: PolicyBinding,
    pub policy_epoch: u64,
    pub admitted_at: i64,
    pub tenant: String,
    pub data_class: String,
    pub ietf_profile: PhotonicIetfProfile,
}

/// Adaptador leve que carrega e revalida um [`SignedPolicyBundle`] sob o schema
/// `arkhe.photonic.policy/1` com `SignaturePolicy::Required`.
#[derive(Debug, Clone)]
pub struct PhotonicPolicyBundleView {
    bundle: SignedPolicyBundle,
    trust_store: TrustStore,
    min_version: u64,
    binding: PolicyBinding,
    rules: PhotonicPolicyRules,
}

impl PhotonicPolicyBundleView {
    /// Verifica `bundle` contra `trust_store` com `SignaturePolicy::Required`,
    /// piso anti-rollback `min_version` e instante `now` (Unix em segundos), e faz o
    /// parsing estrito de `arkhe.photonic.policy/1`.
    pub fn from_bundle(
        bundle: SignedPolicyBundle,
        trust_store: TrustStore,
        min_version: u64,
        now: i64,
    ) -> Result<Self, PhotonicFinalityError> {
        let binding = bundle
            .verify(&trust_store, min_version, SignaturePolicy::Required, now)
            .map_err(PhotonicFinalityError::PolicyBundleRejected)?;
        let rules = PhotonicPolicyRules::from_value(bundle.payload.statements.clone())
            .map_err(PhotonicFinalityError::InvalidPolicyRules)?;
        Ok(Self {
            bundle,
            trust_store,
            min_version,
            binding,
            rules,
        })
    }

    /// Revalida o bundle assinado contra `trust_store` e `min_version` no instante `now`,
    /// confirmando a correspondência exata do [`PolicyBinding`].
    pub fn verify_at(&self, now: i64) -> Result<&PhotonicPolicyRules, PhotonicFinalityError> {
        let verified = self
            .bundle
            .verify(
                &self.trust_store,
                self.min_version,
                SignaturePolicy::Required,
                now,
            )
            .map_err(PhotonicFinalityError::PolicyBundleRejected)?;
        if verified != self.binding {
            return Err(PhotonicFinalityError::PolicyBindingMismatch);
        }
        Ok(&self.rules)
    }

    pub fn policy_binding(&self) -> &PolicyBinding {
        &self.binding
    }

    pub fn rules(&self) -> &PhotonicPolicyRules {
        &self.rules
    }

    pub fn policy_epoch(&self) -> u64 {
        self.rules.policy_epoch
    }

    pub fn bundle(&self) -> &SignedPolicyBundle {
        &self.bundle
    }
}

/// Sink de finalidade fotônica acoplado a um [`PhotonicPolicyBundleView`].
///
/// Enforça os 8/8 gates em modo fail-closed antes de admitir qualquer recibo:
/// 1. Revalidação do `SignedPolicyBundle` (`SignaturePolicy::Required`) + `policy_epoch`.
/// 2. Assinatura Ed25519 do recibo (`verify_strict` via `TrustStore` do runtime).
/// 3. Janela de frescor (`issued_at`, `expires_at`, `max_freshness_secs`).
/// 4. Estado de revogação (`Active` e dispositivo fora de `revoked_device_ids`).
/// 5. Allowlist de `tenant`.
/// 6. Allowlist de `data_class`.
/// 7. Limites físicos `power_bound_mw` e `thermal_bound_c`.
/// 8. Allowlist de perfis IETF (`Ietf204`, `Ietf205`, `OpticalLane`).
#[derive(Debug, Clone)]
pub struct PhotonicFinalitySink {
    policy_view: PhotonicPolicyBundleView,
    receipt_trust_store: TrustStore,
    finalized: Vec<PhotonicFinalityRecord>,
}

impl PhotonicFinalitySink {
    pub fn new(policy_view: PhotonicPolicyBundleView, receipt_trust_store: TrustStore) -> Self {
        Self {
            policy_view,
            receipt_trust_store,
            finalized: Vec::new(),
        }
    }

    /// Avalia os 8/8 gates fotônicos e admite o recibo à finalidade apenas quando todos passam.
    pub fn admit(
        &mut self,
        receipt: &PhotonicExecutionReceipt,
        now: i64,
    ) -> Result<PhotonicFinalityRecord, PhotonicFinalityError> {
        // Gate 1: revalidação do SignedPolicyBundle (`SignaturePolicy::Required`) e `policy_epoch`.
        let rules = self.policy_view.verify_at(now)?;
        if receipt.policy_epoch != rules.policy_epoch {
            return Err(PhotonicFinalityError::PolicyEpochMismatch {
                expected: rules.policy_epoch,
                actual: receipt.policy_epoch,
            });
        }

        // Gate 2: verificação estrita da assinatura Ed25519 do recibo via TrustStore.
        if self.receipt_trust_store.is_empty() {
            return Err(PhotonicFinalityError::ReceiptTrustStoreInvalid(
                "trust store de recibos fotônicos vazio".into(),
            ));
        }
        if receipt.key_id.contains("NOT-FOR-PRODUCTION") {
            return Err(PhotonicFinalityError::ReceiptTrustStoreInvalid(
                "chave de desenvolvimento proibida em produção".into(),
            ));
        }
        let sig_bytes = receipt
            .signature
            .ok_or(PhotonicFinalityError::MissingReceiptSignature)?;
        let verifying_key = self
            .receipt_trust_store
            .get(&receipt.key_id)
            .ok_or_else(|| PhotonicFinalityError::UnknownReceiptKey(receipt.key_id.clone()))?;
        let signature = Signature::from_bytes(&sig_bytes);
        let canonical = receipt.canonical_bytes();
        verifying_key
            .verify_strict(&canonical, &signature)
            .map_err(|_| PhotonicFinalityError::InvalidReceiptSignature)?;

        // Gate 3: janela temporal e frescor (`issued_at`, `expires_at`, `max_freshness_secs`).
        if receipt.issued_at >= receipt.expires_at {
            return Err(PhotonicFinalityError::FreshnessRejected(
                "janela temporal malformada (issued_at >= expires_at)".into(),
            ));
        }
        if now < receipt.issued_at {
            return Err(PhotonicFinalityError::FreshnessRejected(
                "recibo ainda não válido (now < issued_at)".into(),
            ));
        }
        if now >= receipt.expires_at {
            return Err(PhotonicFinalityError::FreshnessRejected(
                "recibo expirado (now >= expires_at)".into(),
            ));
        }
        let age = now.checked_sub(receipt.issued_at).ok_or_else(|| {
            PhotonicFinalityError::FreshnessRejected("overflow no cálculo de frescor".into())
        })?;
        if age > rules.max_freshness_secs {
            return Err(PhotonicFinalityError::FreshnessRejected(format!(
                "frescor excedido: idade {age}s > limite {}s",
                rules.max_freshness_secs
            )));
        }

        // Gate 4: estado de revogação do recibo e lista de dispositivos revogados na política.
        if receipt.revocation_state != PhotonicRevocationState::Active {
            return Err(PhotonicFinalityError::RevocationRejected(format!(
                "estado de revogação {:?} não permitido",
                receipt.revocation_state
            )));
        }
        if rules
            .revoked_device_ids
            .iter()
            .any(|dev| dev == &receipt.device_id)
        {
            return Err(PhotonicFinalityError::RevocationRejected(format!(
                "dispositivo {:?} revogado pela política fotônica",
                receipt.device_id
            )));
        }

        // Gate 5: allowlist de `tenant`.
        if receipt.tenant.trim().is_empty()
            || !rules.allowed_tenants.iter().any(|t| t == &receipt.tenant)
        {
            return Err(PhotonicFinalityError::TenantNotAllowed(
                receipt.tenant.clone(),
            ));
        }

        // Gate 6: allowlist de `data_class`.
        if receipt.data_class.trim().is_empty()
            || !rules
                .allowed_data_classes
                .iter()
                .any(|d| d == &receipt.data_class)
        {
            return Err(PhotonicFinalityError::DataClassNotAllowed(
                receipt.data_class.clone(),
            ));
        }

        // Gate 7: limites físicos `power_bound_mw` e `thermal_bound_c`.
        if receipt.power_mw == 0 || receipt.power_mw > rules.power_bound_mw {
            return Err(PhotonicFinalityError::PowerBoundExceeded {
                measured_mw: receipt.power_mw,
                bound_mw: rules.power_bound_mw,
            });
        }
        if receipt.thermal_c > rules.thermal_bound_c {
            return Err(PhotonicFinalityError::ThermalBoundExceeded {
                measured_c: receipt.thermal_c,
                bound_c: rules.thermal_bound_c,
            });
        }

        // Gate 8: allowlist de perfis IETF (`204`, `205`, `Optical-Lane`).
        if !rules.allowed_ietf_profiles.contains(&receipt.ietf_profile) {
            return Err(PhotonicFinalityError::IetfProfileNotAllowed(
                receipt.ietf_profile,
            ));
        }

        // Proteção contra replay de recibo já finalizado.
        let receipt_digest = receipt.digest();
        if self
            .finalized
            .iter()
            .any(|entry| entry.receipt_digest == receipt_digest)
        {
            return Err(PhotonicFinalityError::DuplicateReceipt(receipt_digest));
        }

        let record = PhotonicFinalityRecord {
            receipt_digest,
            policy_binding: self.policy_view.policy_binding().clone(),
            policy_epoch: rules.policy_epoch,
            admitted_at: now,
            tenant: receipt.tenant.clone(),
            data_class: receipt.data_class.clone(),
            ietf_profile: receipt.ietf_profile,
        };
        self.finalized.push(record.clone());
        Ok(record)
    }

    pub fn finalized_records(&self) -> &[PhotonicFinalityRecord] {
        &self.finalized
    }

    pub fn policy_view(&self) -> &PhotonicPolicyBundleView {
        &self.policy_view
    }
}

/// Assina a projeção canônica sem assinatura (`AKG-CBOR-v1`) de um [`PhotonicExecutionReceipt`].
pub fn sign_photonic_receipt(receipt: &mut PhotonicExecutionReceipt, signer: &SigningKey) {
    let bytes = receipt.canonical_bytes();
    let sig = signer.sign(&bytes);
    receipt.signature = Some(sig.to_bytes());
}
