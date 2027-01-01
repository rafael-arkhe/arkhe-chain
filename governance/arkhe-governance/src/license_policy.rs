//! Versioned, governance-signed SPDX license obligation policy loader.
//!
//! Replaces synthetic inline obligation tables with a signed `SignedPolicyBundle`
//! verified under `SignaturePolicy::Required` against a deployment `TrustStore`.

use crate::{
    policy_bundle::{
        sign_policy_bundle, PolicyBundleError, PolicyPayload, SignaturePolicy, SignedPolicyBundle,
        TrustStore,
    },
    PolicyBinding,
};
use arkhe_core::formal_proof::LicensePolicy;
use ed25519_dalek::SigningKey;
use std::collections::{BTreeMap, BTreeSet};

pub const LICENSE_OBLIGATION_POLICY_ID: &str = "arkhe/spdx23-obligations";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LicensePolicyLoadError {
    Bundle(PolicyBundleError),
    WrongPolicyId(String),
    InvalidLicensePolicy(String),
}

impl std::fmt::Display for LicensePolicyLoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bundle(err) => write!(f, "governance bundle verification failed: {err:?}"),
            Self::WrongPolicyId(id) => write!(f, "unexpected license policy_id: {id}"),
            Self::InvalidLicensePolicy(msg) => write!(f, "invalid license policy payload: {msg}"),
        }
    }
}

impl std::error::Error for LicensePolicyLoadError {}

/// Standard governance-adopted obligation mapping for common SPDX-2.3 licenses.
pub fn adopted_obligation_table() -> (BTreeMap<String, BTreeSet<String>>, BTreeSet<String>) {
    let obligations = BTreeMap::from([
        (
            "MIT".into(),
            BTreeSet::from(["attribution".into(), "license-copy".into()]),
        ),
        (
            "Apache-2.0".into(),
            BTreeSet::from([
                "attribution".into(),
                "license-copy".into(),
                "notice".into(),
                "state-changes".into(),
            ]),
        ),
        (
            "BSD-2-Clause".into(),
            BTreeSet::from(["attribution".into(), "license-copy".into()]),
        ),
        (
            "BSD-3-Clause".into(),
            BTreeSet::from([
                "attribution".into(),
                "license-copy".into(),
                "no-endorsement".into(),
            ]),
        ),
        (
            "ISC".into(),
            BTreeSet::from(["attribution".into(), "license-copy".into()]),
        ),
        ("CC0-1.0".into(), BTreeSet::new()),
        ("MIT-0".into(), BTreeSet::new()),
        ("0BSD".into(), BTreeSet::new()),
        ("Unlicense".into(), BTreeSet::new()),
        (
            "Zlib".into(),
            BTreeSet::from(["attribution".into(), "license-copy".into()]),
        ),
        ("BSL-1.0".into(), BTreeSet::from(["license-copy".into()])),
        (
            "Unicode-3.0".into(),
            BTreeSet::from(["attribution".into(), "license-copy".into()]),
        ),
        (
            "CDLA-Permissive-2.0".into(),
            BTreeSet::from(["attribution".into(), "license-copy".into()]),
        ),
        (
            "Apache-2.0 WITH LLVM-exception".into(),
            BTreeSet::from([
                "attribution".into(),
                "license-copy".into(),
                "notice".into(),
                "state-changes".into(),
            ]),
        ),
        (
            "MPL-2.0".into(),
            BTreeSet::from(["attribution".into(), "file-copyleft".into()]),
        ),
        (
            "GPL-3.0-only".into(),
            BTreeSet::from(["attribution".into(), "strong-copyleft".into()]),
        ),
        (
            "AGPL-3.0-only".into(),
            BTreeSet::from([
                "attribution".into(),
                "strong-copyleft".into(),
                "network-source".into(),
            ]),
        ),
    ]);
    let permitted = BTreeSet::from([
        "attribution".into(),
        "license-copy".into(),
        "notice".into(),
        "state-changes".into(),
        "no-endorsement".into(),
    ]);
    (obligations, permitted)
}

/// Sign a versioned `LicensePolicy` as a governance `SignedPolicyBundle`.
#[allow(clippy::too_many_arguments)]
pub fn sign_license_policy_bundle(
    policy: &LicensePolicy,
    version: u64,
    min_version: u64,
    issuer: &str,
    key_id: &str,
    issued_at: i64,
    expires_at: i64,
    signing_key: &SigningKey,
) -> Result<SignedPolicyBundle, LicensePolicyLoadError> {
    let statements = serde_json::to_value(policy)
        .map_err(|e| LicensePolicyLoadError::InvalidLicensePolicy(e.to_string()))?;
    let payload = PolicyPayload {
        policy_id: LICENSE_OBLIGATION_POLICY_ID.into(),
        statements,
    };
    Ok(sign_policy_bundle(
        payload,
        version,
        min_version,
        issuer,
        key_id,
        issued_at,
        expires_at,
        signing_key,
    ))
}

/// Verify a governance-signed `SignedPolicyBundle` under `SignaturePolicy::Required`
/// and decode its embedded `LicensePolicy`.
pub fn load_verified_license_policy(
    bundle: &SignedPolicyBundle,
    trust_store: &TrustStore,
    current_version: u64,
    now: i64,
) -> Result<(PolicyBinding, LicensePolicy), LicensePolicyLoadError> {
    let binding = bundle
        .verify(trust_store, current_version, SignaturePolicy::Required, now)
        .map_err(LicensePolicyLoadError::Bundle)?;
    if bundle.payload.policy_id != LICENSE_OBLIGATION_POLICY_ID {
        return Err(LicensePolicyLoadError::WrongPolicyId(
            bundle.payload.policy_id.clone(),
        ));
    }
    let policy: LicensePolicy = serde_json::from_value(bundle.payload.statements.clone())
        .map_err(|e| LicensePolicyLoadError::InvalidLicensePolicy(e.to_string()))?;
    if policy.version != 1 {
        return Err(LicensePolicyLoadError::InvalidLicensePolicy(
            "unsupported license policy schema version".into(),
        ));
    }
    if policy.obligations.is_empty() {
        return Err(LicensePolicyLoadError::InvalidLicensePolicy(
            "obligation table must not be empty".into(),
        ));
    }
    if policy.trusted_sbom_issuers.is_empty() || policy.sbom_issuer_threshold == 0 {
        return Err(LicensePolicyLoadError::InvalidLicensePolicy(
            "trusted_sbom_issuers and positive sbom_issuer_threshold are required".into(),
        ));
    }
    if policy.require_zk && policy.require_tee {
        return Err(LicensePolicyLoadError::InvalidLicensePolicy(
            "policy cannot require both ZK and TEE modes simultaneously".into(),
        ));
    }
    if policy.require_tee && policy.tee_config.is_none() {
        return Err(LicensePolicyLoadError::InvalidLicensePolicy(
            "require_tee=true requires tee_config".into(),
        ));
    }
    Ok((binding, policy))
}

/// Load a deployment [`TrustStore`] from a JSON object (legacy flat map or Trust Registry v2),
/// delegating to the canonical SSOT parser in [`crate::policy_bundle::parse_trust_store_json`].
pub fn load_trust_store_from_json(raw: &str) -> Result<TrustStore, LicensePolicyLoadError> {
    crate::policy_bundle::parse_trust_store_json(raw)
        .map_err(LicensePolicyLoadError::InvalidLicensePolicy)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_policy(sbom_key: &SigningKey) -> LicensePolicy {
        let (obligations, permitted_obligations) = adopted_obligation_table();
        LicensePolicy {
            version: 1,
            obligations,
            permitted_obligations,
            require_zk: false,
            zk_config: None,
            require_tee: false,
            tee_config: None,
            trusted_sbom_issuers: BTreeMap::from([(
                "release-sbom-issuer-v1".into(),
                sbom_key.verifying_key().to_bytes(),
            )]),
            sbom_issuer_threshold: 1,
            sigstore_oidc_policy: None,
        }
    }

    #[test]
    fn signed_license_policy_bundle_loads_and_rejects_tampering_or_rollback() {
        let gov_key = SigningKey::from_bytes(&[31; 32]);
        let sbom_key = SigningKey::from_bytes(&[32; 32]);
        let mut trust = TrustStore::new();
        trust.insert_signing("gov-root-v1", &gov_key).unwrap();

        let policy = test_policy(&sbom_key);
        let bundle = sign_license_policy_bundle(
            &policy,
            2,
            1,
            "arkhe-governance",
            "gov-root-v1",
            1_000,
            2_000,
            &gov_key,
        )
        .unwrap();

        let (binding, loaded) = load_verified_license_policy(&bundle, &trust, 1, 1_500).unwrap();
        assert_eq!(binding.policy_id, LICENSE_OBLIGATION_POLICY_ID);
        assert_eq!(binding.version, 2);
        assert_eq!(loaded.digest(), policy.digest());

        // Rollback rejected.
        assert_eq!(
            load_verified_license_policy(&bundle, &trust, 3, 1_500).unwrap_err(),
            LicensePolicyLoadError::Bundle(PolicyBundleError::RollbackDetected)
        );

        // Expired rejected.
        assert_eq!(
            load_verified_license_policy(&bundle, &trust, 1, 2_000).unwrap_err(),
            LicensePolicyLoadError::Bundle(PolicyBundleError::Expired)
        );

        // Unsigned rejected.
        let mut unsigned = bundle.clone();
        unsigned.signature = None;
        assert_eq!(
            load_verified_license_policy(&unsigned, &trust, 1, 1_500).unwrap_err(),
            LicensePolicyLoadError::Bundle(PolicyBundleError::UnsignedBundle)
        );

        // Tampered payload rejected.
        let mut tampered = bundle;
        tampered.payload.statements["require_zk"] = serde_json::json!(true);
        assert_eq!(
            load_verified_license_policy(&tampered, &trust, 1, 1_500).unwrap_err(),
            LicensePolicyLoadError::Bundle(PolicyBundleError::InvalidSignature)
        );
    }

    #[test]
    fn committed_signed_license_policy_bundle_verifies_against_trust_store() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let bundle_raw =
            std::fs::read_to_string(root.join("config/license-policy.signed.json")).unwrap();
        let trust_raw =
            std::fs::read_to_string(root.join("config/license-policy-trust.json")).unwrap();
        let bundle: SignedPolicyBundle = serde_json::from_str(&bundle_raw).unwrap();
        let trust = load_trust_store_from_json(&trust_raw).unwrap();

        let (binding, policy) =
            load_verified_license_policy(&bundle, &trust, 1, 1_797_156_924).unwrap();
        assert_eq!(binding.policy_id, LICENSE_OBLIGATION_POLICY_ID);
        assert_eq!(binding.version, 1);
        assert_eq!(policy.version, 1);
        assert!(!policy.require_zk);
        assert!(!policy.require_tee);
        assert!(policy.obligations.contains_key("MIT"));
        assert!(policy.obligations.contains_key("Apache-2.0"));
        assert!(!policy.permitted_obligations.contains("strong-copyleft"));
    }

    #[test]
    fn load_trust_store_from_json_rejects_duplicate_keys_and_unknown_v2_fields() {
        let k1 = hex::encode(SigningKey::from_bytes(&[41; 32]).verifying_key().to_bytes());
        let k2 = hex::encode(SigningKey::from_bytes(&[42; 32]).verifying_key().to_bytes());

        let dup_flat = format!(r#"{{"gov-root-v1":"{k1}","gov-root-v1":"{k2}"}}"#);
        let err = load_trust_store_from_json(&dup_flat)
            .expect_err("key_id duplicado em TrustStore de licença deve falhar fechado");
        assert!(
            err.to_string().contains("duplicate JSON object key"),
            "erro inesperado: {err}"
        );

        let unknown_v2 = serde_json::json!({
            "version": 2,
            "revocation_epoch": 1,
            "snapshot_ttl_seconds": 300,
            "unexpected_field": "bypass",
            "keys": [{
                "key_id": "gov-root-v1",
                "public_key_hex": k1,
                "active": true
            }]
        })
        .to_string();
        let err = load_trust_store_from_json(&unknown_v2)
            .expect_err("campo desconhecido em TrustStore v2 de licença deve falhar fechado");
        assert!(
            err.to_string().contains("unknown field"),
            "erro inesperado: {err}"
        );
    }

    #[test]
    fn load_trust_store_rejects_duplicate_key_id() {
        let key_a = SigningKey::from_bytes(&[41u8; 32]);
        let key_b = SigningKey::from_bytes(&[42u8; 32]);
        let hex_a = hex::encode(key_a.verifying_key().to_bytes());
        let hex_b = hex::encode(key_b.verifying_key().to_bytes());
        let raw = format!(r#"{{"gov-root-v1":"{hex_a}","gov-root-v1":"{hex_b}"}}"#);

        let err = load_trust_store_from_json(&raw)
            .expect_err("load_trust_store_from_json deve rejeitar key_id duplicado (F0.1)");
        let msg = format!("{err:?}");
        assert!(
            msg.contains("duplicate JSON object key"),
            "esperava erro de chave JSON duplicada, obtido: {msg}"
        );
    }
}
