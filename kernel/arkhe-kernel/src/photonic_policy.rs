//! Adaptador `PhotonicPolicyBundleView` para o schema dedicado `arkhe.photonic.policy/1`.
//!
//! Mantém `SignedPolicyStatements` de `active_policy.rs` intacto enquanto exige
//! verificação criptográfica via `SignedPolicyBundle::verify(..., SignaturePolicy::Required, now)`
//! e converte as regras assinadas para [`PhotonicPolicyEnvelope`] acoplado diretamente
//! ao [`crate::ContainmentGate`], sem motor de decisão paralelo.

use arkhe_core::{
    photonic::{
        PhotonicFinalityError, PhotonicPolicyEnvelope, PhotonicPolicyRules, PhotonicRejectionCode,
    },
    Digest32,
};
use arkhe_governance::{
    policy_bundle::{PolicyBundleError, SignaturePolicy, SignedPolicyBundle, TrustStore},
    PolicyBinding,
};
use std::collections::BTreeSet;

/// Mapeia determinística e fail-closed qualquer erro de validação do `SignedPolicyBundle`
/// para o conjunto fechado de [`PhotonicRejectionCode`].
fn map_policy_bundle_error(err: PolicyBundleError) -> PhotonicFinalityError {
    let code = match err {
        PolicyBundleError::Expired
        | PolicyBundleError::NotYetValid
        | PolicyBundleError::RollbackDetected
        | PolicyBundleError::StaleRevocationEpoch
        | PolicyBundleError::SnapshotExpired => PhotonicRejectionCode::RejectedStalePolicy,
        PolicyBundleError::TrustStoreRequired
        | PolicyBundleError::UnsignedBundle
        | PolicyBundleError::MalformedVersion
        | PolicyBundleError::MalformedWindow
        | PolicyBundleError::UnknownKey
        | PolicyBundleError::InvalidSignature
        | PolicyBundleError::DevKeyForbiddenInProduction => {
            PhotonicRejectionCode::RejectedInvalidReceipt
        }
    };
    PhotonicFinalityError::new(
        code,
        format!("bundle de política fotônica rejeitado (SignaturePolicy::Required): {err:?}"),
    )
}

/// Adaptador leve que carrega, revalida e projeta um [`SignedPolicyBundle`] sob o schema
/// `arkhe.photonic.policy/1` com `SignaturePolicy::Required` diretamente no `ContainmentGate`.
#[derive(Debug, Clone)]
pub struct PhotonicPolicyBundleView {
    bundle: SignedPolicyBundle,
    trust_store: TrustStore,
    min_version: u64,
    binding: PolicyBinding,
    rules: PhotonicPolicyRules,
    allowed_tenants: BTreeSet<String>,
    allowed_data_classes: BTreeSet<String>,
    revoked_device_ids: BTreeSet<String>,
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
            .map_err(map_policy_bundle_error)?;
        let rules = PhotonicPolicyRules::from_value(bundle.payload.statements.clone()).map_err(
            |detail| {
                PhotonicFinalityError::new(
                    PhotonicRejectionCode::RejectedInvalidReceipt,
                    format!("regras de política fotônica inválidas: {detail}"),
                )
            },
        )?;
        let allowed_tenants = rules.allowed_tenants.iter().cloned().collect();
        let allowed_data_classes = rules.allowed_data_classes.iter().cloned().collect();
        let revoked_device_ids = rules.revoked_device_ids.iter().cloned().collect();
        Ok(Self {
            bundle,
            trust_store,
            min_version,
            binding,
            rules,
            allowed_tenants,
            allowed_data_classes,
            revoked_device_ids,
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
            .map_err(map_policy_bundle_error)?;
        if verified != self.binding {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                "policy binding não corresponde ao bundle fotônico ativo",
            ));
        }
        Ok(&self.rules)
    }

    /// Consulta indexada (`O(log N)`) se `tenant` pertence à allowlist da política assinada.
    pub fn is_tenant_allowed(&self, tenant: &str) -> bool {
        self.allowed_tenants.contains(tenant)
    }

    /// Consulta indexada (`O(log N)`) se `data_class` pertence à allowlist da política assinada.
    pub fn is_data_class_allowed(&self, data_class: &str) -> bool {
        self.allowed_data_classes.contains(data_class)
    }

    /// Consulta indexada (`O(log N)`) se `device_id` consta na lista de dispositivos revogados.
    pub fn is_device_revoked(&self, device_id: &str) -> bool {
        self.revoked_device_ids.contains(device_id)
    }

    /// Conjunto pré-indexado (`BTreeSet`) de tenants autorizados pela política fotônica.
    pub fn allowed_tenants(&self) -> &BTreeSet<String> {
        &self.allowed_tenants
    }

    /// Conjunto pré-indexado (`BTreeSet`) de classes de dados autorizadas pela política fotônica.
    pub fn allowed_data_classes(&self) -> &BTreeSet<String> {
        &self.allowed_data_classes
    }

    /// Conjunto pré-indexado (`BTreeSet`) de dispositivos revogados pela política fotônica.
    pub fn revoked_device_ids(&self) -> &BTreeSet<String> {
        &self.revoked_device_ids
    }

    /// Converte o bundle assinado validado em um [`PhotonicPolicyEnvelope`] pronto para
    /// avaliação no `ContainmentGate`, combinando as regras assinadas com os parâmetros
    /// físicos da porta/enlace óptico.
    #[allow(clippy::too_many_arguments)]
    pub fn to_policy_envelope(
        &self,
        safety_plane_epoch: u64,
        now_ns: u64,
        allowed_routes: BTreeSet<String>,
        max_tfln_bias_drift_mv: u32,
        max_link_ber_e12: u64,
        expected_fingerprint: Digest32,
        wavelength_id: impl Into<String>,
        switch_port: impl Into<String>,
    ) -> PhotonicPolicyEnvelope {
        let max_freshness_window_ns = u64::try_from(self.rules.max_freshness_secs)
            .unwrap_or(0)
            .saturating_mul(1_000_000_000);
        PhotonicPolicyEnvelope {
            current_policy_epoch: self.rules.policy_epoch,
            safety_plane_epoch,
            now_ns,
            max_freshness_window_ns,
            allowed_routes,
            allowed_tenants: self.allowed_tenants.clone(),
            allowed_data_classes: self.rules.allowed_data_classes.clone(),
            allowed_ietf_profiles: self.rules.allowed_ietf_profiles.clone(),
            max_power_bound_mw: self.rules.power_bound_mw,
            max_thermal_bound_c: self.rules.thermal_bound_c,
            max_tfln_bias_drift_mv,
            max_link_ber_e12,
            expected_fingerprint,
            wavelength_id: wavelength_id.into(),
            switch_port: switch_port.into(),
        }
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
