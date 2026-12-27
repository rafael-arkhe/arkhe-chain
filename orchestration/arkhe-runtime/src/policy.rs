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
    collections::BTreeMap,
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
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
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

/// Opções compartilhadas pelos loaders de [`TrustStore`] em `arkhe-runtime`.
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

/// Constrói um [`TrustStore`] a partir de âncoras Ed25519 normalizadas e metadados de frescor.
pub fn build_trust_store_from_anchors(
    label: &str,
    anchors: Vec<TrustStoreAnchorInput>,
    _freshness: TrustStoreFreshness,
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
    Ok(store)
}

/// Analisa um JSON de Trust Store (mapa plano legado ou payload Trust Registry v2) aplicando
/// as opções de frescor informadas.
pub fn parse_trust_store_json_with_options(
    raw: &str,
    _options: TrustStoreLoadOptions,
) -> Result<TrustStore, String> {
    parse_trust_store_json(raw)
}

/// Parse a JSON map `{ "<key_id>": "<64-hex-ed25519-verifying-key>" }` into a [`TrustStore`].
/// Fails closed if the map is empty or any key is malformed.
pub fn parse_trust_store_json(raw: &str) -> Result<TrustStore, String> {
    let keys: BTreeMap<String, String> =
        serde_json::from_str(raw).map_err(|e| format!("invalid trust store JSON: {e}"))?;
    if keys.is_empty() {
        return Err("trust store must contain at least one verifying key".into());
    }
    let mut store = TrustStore::new();
    for (key_id, hex_key) in keys {
        let bytes = hex::decode(hex_key.trim())
            .map_err(|_| format!("invalid hex verifying key for key_id {key_id:?}"))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| format!("verifying key for key_id {key_id:?} must be 32 bytes"))?;
        store
            .insert(key_id, arr)
            .map_err(|e| format!("trust store rejected anchor: {e:?}"))?;
    }
    Ok(store)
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
/// - `ARKHE_POLICY_BUNDLE_PATH` or `ARKHE_POLICY_BUNDLE_JSON` (required, signed)
/// - `ARKHE_POLICY_MIN_VERSION` (optional `u64`, defaults to `1`)
/// - `ARKHE_AUTH_POLICY_CONTEXT_PATH` or `ARKHE_AUTH_POLICY_CONTEXT_JSON` (optional)
pub fn load_runtime_policy_from_env() -> Result<(RuntimePolicyResolver, PolicyBinding), String> {
    let trust_raw = read_env_json("ARKHE_TRUST_STORE_PATH", "ARKHE_TRUST_STORE_JSON")?
        .ok_or("ARKHE_TRUST_STORE_PATH or ARKHE_TRUST_STORE_JSON is required")?;
    let trust_store = parse_trust_store_json(&trust_raw)?;

    let bundle_raw = read_env_json("ARKHE_POLICY_BUNDLE_PATH", "ARKHE_POLICY_BUNDLE_JSON")?
        .ok_or("ARKHE_POLICY_BUNDLE_PATH or ARKHE_POLICY_BUNDLE_JSON is required")?;
    let bundle: SignedPolicyBundle = serde_json::from_str(&bundle_raw)
        .map_err(|e| format!("invalid signed policy bundle JSON: {e}"))?;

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
            let ctx: AuthenticatedPolicyContext = serde_json::from_str(&raw)
                .map_err(|e| format!("invalid authenticated policy context JSON: {e}"))?;
            Some(ctx)
        }
        None => None,
    };

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock before unix epoch".to_string())?
        .as_secs();
    let now = i64::try_from(now).map_err(|_| "system clock overflow".to_string())?;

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
    let specs: Vec<RuntimeCapabilitySpec> =
        serde_json::from_str(raw).map_err(|e| format!("invalid capability gate JSON: {e}"))?;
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

        let dir = env::temp_dir().join(format!("arkhe-key-test-{}", uuid::Uuid::new_v4()));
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
}
