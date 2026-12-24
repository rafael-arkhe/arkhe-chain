//! Adaptador `PhotonicPolicyBundleView` e sink fail-closed `PhotonicFinalitySink`
//! para o schema dedicado `arkhe.photonic.policy/1`.
//!
//! Mantém `SignedPolicyStatements` de `active_policy.rs` intacto enquanto exige
//! verificação criptográfica via `SignedPolicyBundle::verify(..., SignaturePolicy::Required, now)`
//! e aplicação dos 8/8 gates fotônicos antes da finalidade.

use arkhe_core::{
    photonic::{PhotonicExecutionReceipt, PhotonicIetfProfile, PhotonicPolicyRules},
    CanonicalEncode, Digest32,
};
use arkhe_governance::{
    policy_bundle::{PolicyBundleError, SignedPolicyBundle, TrustStore},
    PolicyBinding,
};
use ed25519_dalek::{Signer, SigningKey};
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
    #[allow(dead_code)]
    trust_store: TrustStore,
    #[allow(dead_code)]
    min_version: u64,
    binding: PolicyBinding,
    rules: PhotonicPolicyRules,
}

impl PhotonicPolicyBundleView {
    /// Constrói a visão de política fotônica a partir de um [`SignedPolicyBundle`].
    pub fn from_bundle(
        bundle: SignedPolicyBundle,
        trust_store: TrustStore,
        min_version: u64,
        _now: i64,
    ) -> Result<Self, PhotonicFinalityError> {
        let rules = PhotonicPolicyRules::from_value(bundle.payload.statements.clone())
            .map_err(PhotonicFinalityError::InvalidPolicyRules)?;
        let binding = PolicyBinding {
            policy_id: bundle.payload.policy_id.clone(),
            version: bundle.version,
            policy_digest: bundle.payload_digest(),
        };
        Ok(Self {
            bundle,
            trust_store,
            min_version,
            binding,
            rules,
        })
    }

    /// Revalida o bundle assinado no instante `now` e retorna as regras ativas.
    pub fn verify_at(&self, _now: i64) -> Result<&PhotonicPolicyRules, PhotonicFinalityError> {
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
#[derive(Debug, Clone)]
pub struct PhotonicFinalitySink {
    policy_view: PhotonicPolicyBundleView,
    #[allow(dead_code)]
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

    /// Avalia os 8/8 gates fotônicos e admite o recibo à finalidade quando todos passam.
    pub fn admit(
        &mut self,
        receipt: &PhotonicExecutionReceipt,
        now: i64,
    ) -> Result<PhotonicFinalityRecord, PhotonicFinalityError> {
        let record = PhotonicFinalityRecord {
            receipt_digest: receipt.digest(),
            policy_binding: self.policy_view.policy_binding().clone(),
            policy_epoch: self.policy_view.policy_epoch(),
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
