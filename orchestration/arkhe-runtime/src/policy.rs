//! Production signed policy loading and optional `AuthenticatedResolver` wrapping.
//!
//! Fails closed whenever the `TrustStore` is empty, the `SignedPolicyBundle` is
//! unsigned/expired/rolled back, or required configuration is missing.

use arkhe_core::{work::WorkIntent, Digest32};
use arkhe_governance::{
    authenticated::AuthenticatedResolver,
    policy_bundle::{SignedPolicyBundle, TrustStore},
    EvidenceKindRequirement, PolicyBinding, PolicyResolver, PolicyVerdict,
};
use arkhe_kernel::active_policy::SignedPolicyResolver;
use arkhe_verify_core::policy::Context as AuthenticatedPolicyContext;
use ed25519_dalek::SigningKey;
use std::{
    env, fs,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

/// Live runtime policy resolver backed by a cryptographically verified
/// [`SignedPolicyBundle`] and [`TrustStore`], optionally wrapped with
/// [`AuthenticatedResolver`] when an authenticated policy profile is configured.
pub enum RuntimePolicyResolver {
    Signed(SignedPolicyResolver),
    Authenticated(AuthenticatedResolver<SignedPolicyResolver>),
}

impl RuntimePolicyResolver {
    pub fn from_signed_bundle(
        bundle: SignedPolicyBundle,
        trust_store: TrustStore,
        min_version: u64,
        authenticated_context: Option<AuthenticatedPolicyContext>,
        now: i64,
    ) -> Result<(Self, PolicyBinding), String> {
        let (signed, binding) =
            SignedPolicyResolver::from_bundle(bundle, trust_store, min_version, now)?;
        let resolver = match authenticated_context {
            Some(ctx) => Self::Authenticated(AuthenticatedResolver::new(signed, ctx)),
            None => Self::Signed(signed),
        };
        Ok((resolver, binding))
    }

    pub fn is_authenticated(&self) -> bool {
        matches!(self, Self::Authenticated(_))
    }

    /// Returns `true` when the active signed policy bundle enables AP2 verification,
    /// requiring `ARKHE_AP2_ROLE_URL` to be configured at startup (fail-closed).
    pub fn requires_ap2_verification(&self) -> bool {
        match self {
            Self::Signed(r) => r.ap2_verification_enabled(),
            Self::Authenticated(r) => r.inner().ap2_verification_enabled(),
        }
    }
}

impl PolicyResolver for RuntimePolicyResolver {
    fn authenticated_context(
        &self,
        intent: &WorkIntent,
        binding: &PolicyBinding,
    ) -> Option<AuthenticatedPolicyContext> {
        match self {
            Self::Signed(r) => r.authenticated_context(intent, binding),
            Self::Authenticated(r) => r.authenticated_context(intent, binding),
        }
    }

    fn required_formal_predicate(
        &self,
        intent: &WorkIntent,
        binding: &PolicyBinding,
    ) -> Option<arkhe_core::formal_proof::FormalPredicate> {
        match self {
            Self::Signed(r) => r.required_formal_predicate(intent, binding),
            Self::Authenticated(r) => r.required_formal_predicate(intent, binding),
        }
    }

    fn required_budget_proof(
        &self,
        intent: &WorkIntent,
        binding: &PolicyBinding,
    ) -> Option<arkhe_core::output_proof::BudgetSpec> {
        match self {
            Self::Signed(r) => r.required_budget_proof(intent, binding),
            Self::Authenticated(r) => r.required_budget_proof(intent, binding),
        }
    }

    fn review_routing_required(&self, intent: &WorkIntent, binding: &PolicyBinding) -> bool {
        match self {
            Self::Signed(r) => r.review_routing_required(intent, binding),
            Self::Authenticated(r) => r.review_routing_required(intent, binding),
        }
    }

    fn human_review_modules(&self, intent: &WorkIntent, binding: &PolicyBinding) -> Vec<String> {
        match self {
            Self::Signed(r) => r.human_review_modules(intent, binding),
            Self::Authenticated(r) => r.human_review_modules(intent, binding),
        }
    }

    fn automatic_review_approved(&self, intent: &WorkIntent, binding: &PolicyBinding) -> bool {
        match self {
            Self::Signed(r) => r.automatic_review_approved(intent, binding),
            Self::Authenticated(r) => r.automatic_review_approved(intent, binding),
        }
    }

    fn required_classification_policy(
        &self,
        intent: &WorkIntent,
        binding: &PolicyBinding,
    ) -> Option<Digest32> {
        match self {
            Self::Signed(r) => r.required_classification_policy(intent, binding),
            Self::Authenticated(r) => r.required_classification_policy(intent, binding),
        }
    }

    fn required_worker_evidence(
        &self,
        intent: &WorkIntent,
        binding: &PolicyBinding,
    ) -> Option<EvidenceKindRequirement> {
        match self {
            Self::Signed(r) => r.required_worker_evidence(intent, binding),
            Self::Authenticated(r) => r.required_worker_evidence(intent, binding),
        }
    }

    fn resolve(&self, intent: &WorkIntent, binding: &PolicyBinding) -> PolicyVerdict {
        match self {
            Self::Signed(r) => r.resolve(intent, binding),
            Self::Authenticated(r) => r.resolve(intent, binding),
        }
    }
}

pub use arkhe_governance::policy_bundle::{
    build_trust_store_from_anchors, decode_hex_verifying_key, parse_signed_policy_bundle_json,
    parse_trust_store_json, parse_trust_store_json_with_options, TrustStoreAnchorInput,
    TrustStoreFreshness, TrustStoreLoadMode, TrustStoreLoadOptions, ENV_TRUST_MIN_REVOCATION_EPOCH,
    ENV_TRUST_SNAPSHOT_TTL_SECONDS,
};

fn current_unix_timestamp() -> Result<i64, String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock before unix epoch".to_string())?
        .as_secs();
    i64::try_from(now).map_err(|_| "system clock overflow".to_string())
}

fn read_env_json(path_var: &str, inline_var: &str) -> Result<Option<String>, String> {
    if let Ok(path) = env::var(path_var) {
        if !path.trim().is_empty() {
            let content = fs::read_to_string(&path)
                .map_err(|e| format!("failed to read {path_var} ({path}): {e}"))?;
            return Ok(Some(content));
        }
    }
    if let Ok(raw) = env::var(inline_var) {
        if !raw.trim().is_empty() {
            return Ok(Some(raw));
        }
    }
    Ok(None)
}

/// Load and verify the production signed policy bundle, deployment trust store,
/// rollback floor, and optional authenticated policy profile from environment variables:
/// - `ARKHE_TRUST_STORE_PATH` or `ARKHE_TRUST_STORE_JSON` (required, non-empty)
/// - `ARKHE_TRUST_MIN_REVOCATION_EPOCH` (optional `u64`, monotonic floor)
/// - `ARKHE_TRUST_SNAPSHOT_TTL_SECONDS` (required `> 0` unless provided in Trust Registry v2 JSON)
/// - `ARKHE_POLICY_BUNDLE_PATH` or `ARKHE_POLICY_BUNDLE_JSON` (required, signed)
/// - `ARKHE_POLICY_MIN_VERSION` (optional `u64`, defaults to `1`)
/// - `ARKHE_AUTH_POLICY_CONTEXT_PATH` or `ARKHE_AUTH_POLICY_CONTEXT_JSON` (optional)
pub fn load_runtime_policy_from_env() -> Result<(RuntimePolicyResolver, PolicyBinding), String> {
    let now = current_unix_timestamp()?;
    let trust_raw = read_env_json("ARKHE_TRUST_STORE_PATH", "ARKHE_TRUST_STORE_JSON")?
        .ok_or("ARKHE_TRUST_STORE_PATH or ARKHE_TRUST_STORE_JSON is required")?;
    let trust_opts = TrustStoreLoadOptions::production_from_env()?.with_now(now);
    let trust_store = parse_trust_store_json_with_options(&trust_raw, trust_opts)?;

    let bundle_raw = read_env_json("ARKHE_POLICY_BUNDLE_PATH", "ARKHE_POLICY_BUNDLE_JSON")?
        .ok_or("ARKHE_POLICY_BUNDLE_PATH or ARKHE_POLICY_BUNDLE_JSON is required")?;
    let bundle = parse_signed_policy_bundle_json(&bundle_raw)?;

    let min_version = match env::var("ARKHE_POLICY_MIN_VERSION") {
        Ok(raw) if !raw.trim().is_empty() => raw
            .trim()
            .parse::<u64>()
            .map_err(|_| "invalid ARKHE_POLICY_MIN_VERSION".to_string())?,
        _ => 1,
    };

    let auth_ctx = match read_env_json(
        "ARKHE_AUTH_POLICY_CONTEXT_PATH",
        "ARKHE_AUTH_POLICY_CONTEXT_JSON",
    )? {
        Some(raw) => {
            let ctx: AuthenticatedPolicyContext = arkhe_verify_core::from_json_str_strict(&raw)
                .map_err(|e| format!("invalid authenticated policy context JSON: {e}"))?;
            Some(ctx)
        }
        None => None,
    };

    RuntimePolicyResolver::from_signed_bundle(bundle, trust_store, min_version, auth_ctx, now)
}

/// Serializable runtime capability entry converted into [`arkhe_gate::Capability`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeCapabilitySpec {
    pub principal: String,
    pub action: String,
    pub scope: String,
    pub expires_at: u64,
}

/// Parse and validate a JSON array of [`RuntimeCapabilitySpec`] into a fail-closed
/// [`arkhe_gate::Gate`]. Rejects empty lists, blank fields, and already-expired entries.
pub fn parse_capability_gate_json(raw: &str, now: u64) -> Result<arkhe_gate::Gate, String> {
    let specs: Vec<RuntimeCapabilitySpec> = arkhe_verify_core::from_json_str_strict(raw)
        .map_err(|e| format!("invalid capability gate JSON: {e}"))?;
    if specs.is_empty() {
        return Err("capability gate configuration must contain at least one capability".into());
    }
    let mut capabilities = Vec::with_capacity(specs.len());
    for (idx, spec) in specs.into_iter().enumerate() {
        if spec.principal.trim().is_empty()
            || spec.action.trim().is_empty()
            || spec.scope.trim().is_empty()
        {
            return Err(format!(
                "capability entry #{idx} must specify non-empty principal, action, and scope"
            ));
        }
        if spec.expires_at <= now {
            return Err(format!(
                "capability entry #{idx} is already expired (expires_at={} <= now={now})",
                spec.expires_at
            ));
        }
        capabilities.push(arkhe_gate::Capability {
            principal: spec.principal,
            action: spec.action,
            scope: spec.scope,
            expires_at: spec.expires_at,
        });
    }
    Ok(arkhe_gate::Gate { capabilities })
}

/// Load and validate the production `arkhe-gate` capability set from environment variables:
/// - `ARKHE_CAPABILITIES_PATH` or `ARKHE_CAPABILITIES_JSON` (required, non-empty, unexpired)
pub fn load_capability_gate_from_env() -> Result<arkhe_gate::Gate, String> {
    let raw = read_env_json("ARKHE_CAPABILITIES_PATH", "ARKHE_CAPABILITIES_JSON")?
        .ok_or("ARKHE_CAPABILITIES_PATH or ARKHE_CAPABILITIES_JSON is required")?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock before unix epoch".to_string())?
        .as_secs();
    parse_capability_gate_json(&raw, now)
}

/// Load an Ed25519 signing key from an explicit hex key file and enforce `0600`
/// permissions on Unix hosts. Fails closed if the file is missing, is not a regular
/// file, has permissions other than `0600`, or does not contain a valid 32-byte hex seed.
pub fn load_strict_signing_key_file(path: &Path, label: &str) -> Result<SigningKey, String> {
    let meta = fs::metadata(path)
        .map_err(|e| format!("{label} signing key {} inaccessible: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "{label} signing key {} must be a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(format!(
                "{label} signing key {} permissions {:04o} rejected (must be 0600)",
                path.display(),
                mode
            ));
        }
    }
    let text = fs::read_to_string(path)
        .map_err(|e| format!("failed reading {label} signing key {}: {e}", path.display()))?;
    let raw = hex::decode(text.trim())
        .map_err(|e| format!("invalid hex for {label} signing key: {e}"))?;
    let seed: [u8; 32] = raw
        .try_into()
        .map_err(|_| format!("{label} signing key must be exactly 32 bytes (64 hex chars)"))?;
    Ok(SigningKey::from_bytes(&seed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_gate::{Decision, DenyReason};

    #[test]
    fn parse_capability_gate_rejects_empty_and_expired_and_accepts_valid() {
        assert!(parse_capability_gate_json("[]", 100).is_err());
        assert!(parse_capability_gate_json(
            r#"[{"principal":"","action":"DraftDocument","scope":"pol-1","expires_at":200}]"#,
            100
        )
        .is_err());
        assert!(parse_capability_gate_json(
            r#"[{"principal":"alice","action":"DraftDocument","scope":"pol-1","expires_at":100}]"#,
            100
        )
        .is_err());

        let gate = parse_capability_gate_json(
            r#"[{"principal":"alice","action":"DraftDocument","scope":"pol-1","expires_at":200}]"#,
            100,
        )
        .expect("valid capability config");
        assert!(matches!(
            gate.decide("alice", "DraftDocument", "pol-1", 150),
            Decision::Allow { .. }
        ));
        assert!(matches!(
            gate.decide("alice", "DraftDocument", "pol-1", 200),
            Decision::Deny {
                reason: DenyReason::Expired
            }
        ));
    }

    #[cfg(unix)]
    #[test]
    fn load_strict_signing_key_file_enforces_0600_and_presence() {
        use std::os::unix::fs::PermissionsExt;

        let dir = env::temp_dir().join(format!("arkhe-key-test-{}", uuid::Uuid::now_v7()));
        fs::create_dir_all(&dir).unwrap();
        let missing = dir.join("missing.key.hex");
        assert!(load_strict_signing_key_file(&missing, "test").is_err());

        let key_path = dir.join("strict.key.hex");
        let seed_hex = hex::encode([0x42u8; 32]);
        fs::write(&key_path, &seed_hex).unwrap();

        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        let err = load_strict_signing_key_file(&key_path, "test")
            .expect_err("0644 permissions must be rejected");
        assert!(err.contains("0600"), "unexpected error: {err}");

        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(load_strict_signing_key_file(&key_path, "test").is_err());

        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        let key = load_strict_signing_key_file(&key_path, "test")
            .expect("0600 key file with 32-byte hex seed must load");
        assert_eq!(key.to_bytes(), [0x42u8; 32]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_trust_store_json_propagates_v2_freshness_and_enforces_production_fail_closed() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let inactive_signer = SigningKey::from_bytes(&[8u8; 32]);
        let pubkey_hex = hex::encode(signer.verifying_key().to_bytes());
        let pubkey_bytes = signer.verifying_key().to_bytes();
        let now = 1_750_000_000i64;

        // 1. Formato legado plano aceito em modo compatível, rejeitado sem TTL em produção.
        let flat = serde_json::json!({ "gov-1": pubkey_hex }).to_string();
        let compat_store = parse_trust_store_json(&flat).expect("legacy flat map in compat mode");
        assert!(compat_store.get("gov-1").is_some());
        assert!(
            parse_trust_store_json_with_options(&flat, TrustStoreLoadOptions::production(now))
                .is_err()
        );

        // 2. Variáveis de ambiente dedicadas e rejeição fail-closed de valores inválidos.
        assert!(
            TrustStoreLoadOptions::from_env_with(TrustStoreLoadMode::Production, |k| {
                (k == ENV_TRUST_MIN_REVOCATION_EPOCH).then(|| "not-a-number".to_string())
            })
            .is_err()
        );
        let env_opts =
            TrustStoreLoadOptions::from_env_with(TrustStoreLoadMode::Production, |k| match k {
                ENV_TRUST_MIN_REVOCATION_EPOCH => Some("2".to_string()),
                ENV_TRUST_SNAPSHOT_TTL_SECONDS => Some("300".to_string()),
                _ => None,
            })
            .expect("valid env options")
            .with_now(now);
        assert_eq!(env_opts.min_revocation_epoch_override, Some(2));
        assert_eq!(env_opts.snapshot_ttl_seconds_override, Some(300));

        // 3. Payload Trust Registry v2 (chaves como array com `active: false` ignorada e `snapshot_issued_at`).
        let v2_payload = serde_json::json!({
            "version": 2,
            "registry_id": "arkhe-main",
            "revocation_epoch": 3,
            "snapshot_issued_at": now - 15,
            "snapshot_ttl_seconds": 600,
            "keys": [
                {
                    "key_id": "gov-active",
                    "public_key": pubkey_bytes,
                    "active": true
                },
                {
                    "key_id": "gov-revoked",
                    "public_key": inactive_signer.verifying_key().to_bytes(),
                    "active": false
                }
            ]
        })
        .to_string();
        let v2_store = parse_trust_store_json_with_options(&v2_payload, env_opts)
            .expect("fresh Trust Registry v2 payload must load in production");
        assert!(v2_store.get("gov-active").is_some());
        assert!(v2_store.get("gov-revoked").is_none());
        assert_eq!(v2_store.revocation_epoch(), 3);
        assert_eq!(v2_store.min_revocation_epoch(), 2);
        // TTL efetivo aplica o menor teto entre payload (600) e override de ambiente (300).
        assert_eq!(v2_store.snapshot_ttl_seconds(), 300);
        assert_eq!(v2_store.snapshot_fetched_at(), Some(now - 15));
        assert!(v2_store.check_freshness(2, now).is_ok());
        assert!(v2_store.check_freshness(2, now + 300).is_err());

        // 4. TTL = 0 rejeitado fail-closed em produção.
        let zero_ttl = env_opts.with_snapshot_ttl_seconds(0);
        assert!(parse_trust_store_json_with_options(&v2_payload, zero_ttl).is_err());

        // 5. F0.1: chaves duplicadas e campos desconhecidos em Trust Registry v2 falham fechado.
        let dup_v2 = format!(
            r#"{{"version":2,"revocation_epoch":1,"revocation_epoch":3,"snapshot_issued_at":{},"snapshot_ttl_seconds":600,"keys":[{{"key_id":"gov-active","public_key_hex":"{pubkey_hex}","active":true}}]}}"#,
            now - 15
        );
        let dup_err = parse_trust_store_json_with_options(&dup_v2, env_opts)
            .expect_err("chave duplicada em TrustStore v2 deve ser rejeitada");
        assert!(
            dup_err.contains("duplicate JSON object key"),
            "erro inesperado: {dup_err}"
        );

        let unknown_v2 = serde_json::json!({
            "version": 2,
            "revocation_epoch": 3,
            "snapshot_issued_at": now - 15,
            "snapshot_ttl_seconds": 600,
            "unexpected_top_field": true,
            "keys": [{
                "key_id": "gov-active",
                "public_key": pubkey_bytes,
                "active": true
            }]
        })
        .to_string();
        let unknown_err = parse_trust_store_json_with_options(&unknown_v2, env_opts)
            .expect_err("campo desconhecido em TrustStore v2 deve ser rejeitado");
        assert!(
            unknown_err.contains("unknown field"),
            "erro inesperado: {unknown_err}"
        );
    }

    #[test]
    fn runtime_strict_parsers_reject_duplicate_keys_in_auth_context_and_capabilities() {
        let dup_ctx = r#"{
            "policy":{"policy_id":"p1","max_amount_cents":100,"allowed":[]},
            "principal_keys":{"alice":[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1],"alice":[2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2]},
            "worker_keys":{},
            "audience":"arkhe",
            "now":1000
        }"#;
        let err = arkhe_verify_core::from_json_str_strict::<AuthenticatedPolicyContext>(dup_ctx)
            .expect_err("AuthenticatedPolicyContext com key duplicada deve falhar fechado");
        assert!(
            err.to_string().contains("duplicate JSON object key"),
            "erro inesperado: {err}"
        );

        let dup_cap = r#"[{"principal":"alice","principal":"bob","action":"DraftDocument","scope":"pol-1","expires_at":200}]"#;
        let err = parse_capability_gate_json(dup_cap, 100)
            .expect_err("capability JSON com chave duplicada deve falhar fechado");
        assert!(
            err.contains("duplicate JSON object key"),
            "erro inesperado: {err}"
        );
    }

    #[test]
    fn parse_trust_store_rejects_duplicate_revocation_epoch_and_unknown_v2_fields() {
        let signer = SigningKey::from_bytes(&[19u8; 32]);
        let pubkey_hex = hex::encode(signer.verifying_key().to_bytes());
        let now = 1_750_000_000i64;
        let opts = TrustStoreLoadOptions::production(now);

        // Chave `revocation_epoch` duplicada deve falhar fechado (sem last-key-wins).
        let dup_epoch_json = format!(
            r#"{{"version":2,"revocation_epoch":1,"revocation_epoch":9,"snapshot_issued_at":{},"snapshot_ttl_seconds":600,"keys":{{"gov-1":"{pubkey_hex}"}}}}"#,
            now - 10
        );
        let dup_err = parse_trust_store_json_with_options(&dup_epoch_json, opts)
            .expect_err("revocation_epoch duplicado deve ser rejeitado (F0.1)");
        assert!(
            dup_err.contains("duplicate JSON object key"),
            "esperava erro de chave JSON duplicada, obtido: {dup_err}"
        );

        // Campo desconhecido no nível raiz do payload Trust Registry v2 deve falhar fechado.
        let unknown_v2_json = format!(
            r#"{{"version":2,"revocation_epoch":3,"snapshot_issued_at":{},"snapshot_ttl_seconds":600,"unknown_v2_field":true,"keys":{{"gov-1":"{pubkey_hex}"}}}}"#,
            now - 10
        );
        let unknown_err = parse_trust_store_json_with_options(&unknown_v2_json, opts).expect_err(
            "campo top-level desconhecido em Trust Registry v2 deve ser rejeitado (F0.1)",
        );
        assert!(
            unknown_err.contains("unknown") && unknown_err.contains("unknown_v2_field"),
            "esperava erro de campo desconhecido em Trust Registry v2, obtido: {unknown_err}"
        );
    }
}
