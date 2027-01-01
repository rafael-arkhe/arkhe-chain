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

fn decode_json_public_key(
    key_id: &str,
    value: &serde_json::Value,
    label: &str,
) -> Result<[u8; 32], String> {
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

fn parse_optional_u64_field(
    obj: &serde_json::Map<String, serde_json::Value>,
    field: &str,
    label: &str,
) -> Result<Option<u64>, String> {
    match obj.get(field) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .ok_or_else(|| format!("{label}: field {field:?} must be a non-negative integer"))
            .map(Some),
    }
}

fn parse_optional_i64_field(
    obj: &serde_json::Map<String, serde_json::Value>,
    field: &str,
    label: &str,
) -> Result<Option<i64>, String> {
    match obj.get(field) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => v
            .as_i64()
            .ok_or_else(|| format!("{label}: field {field:?} must be a signed integer"))
            .map(Some),
    }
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

/// Analisa um JSON de Trust Store (mapa plano legado ou payload Trust Registry v2) aplicando
/// as opções de frescor informadas.
pub fn parse_trust_store_json_with_options(
    raw: &str,
    options: TrustStoreLoadOptions,
) -> Result<TrustStore, String> {
    const LABEL: &str = "trust_store";
    const ALLOWED_V2_TOP_LEVEL_FIELDS: &[&str] = &[
        "version",
        "keys",
        "anchors",
        "revocation_epoch",
        "min_revocation_epoch",
        "snapshot_ttl_seconds",
        "snapshot_fetched_at",
        "snapshot_issued_at",
        // Cabeçalho canônico de `GovernanceTrustRegistry` (v2).
        "registry_id",
        "threshold",
        "min_distinct_orgs",
        "min_distinct_jurisdictions",
        "min_independent_custody",
    ];
    let value: serde_json::Value =
        arkhe_verify_core::parse_json_value_no_duplicate_keys(raw.as_bytes())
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
        || obj.contains_key("version");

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

    for key in obj.keys() {
        if !ALLOWED_V2_TOP_LEVEL_FIELDS.contains(&key.as_str()) {
            return Err(format!(
                "invalid trust store JSON: unknown field {key:?} in structured Trust Registry v2 payload"
            ));
        }
    }

    let snapshot_fetched_at = match parse_optional_i64_field(obj, "snapshot_fetched_at", LABEL)? {
        Some(ts) => Some(ts),
        None => parse_optional_i64_field(obj, "snapshot_issued_at", LABEL)?,
    };
    let freshness = TrustStoreFreshness {
        revocation_epoch: parse_optional_u64_field(obj, "revocation_epoch", LABEL)?,
        min_revocation_epoch: parse_optional_u64_field(obj, "min_revocation_epoch", LABEL)?,
        snapshot_ttl_seconds: parse_optional_u64_field(obj, "snapshot_ttl_seconds", LABEL)?,
        snapshot_fetched_at,
    };

    let keys_value = obj
        .get("keys")
        .or_else(|| obj.get("anchors"))
        .ok_or_else(|| {
            "invalid trust store JSON: structured payload must include \"keys\" or \"anchors\""
                .to_string()
        })?;

    let mut anchors = Vec::new();
    match keys_value {
        serde_json::Value::Object(map) => {
            for (key_id, key_val) in map {
                let public_key = decode_json_public_key(key_id, key_val, LABEL)?;
                anchors.push(TrustStoreAnchorInput {
                    key_id: key_id.clone(),
                    public_key,
                });
            }
        }
        serde_json::Value::Array(entries) => {
            for (idx, entry) in entries.iter().enumerate() {
                let entry_obj = entry
                    .as_object()
                    .ok_or_else(|| format!("{LABEL}: key entry #{idx} must be a JSON object"))?;
                if let Some(active) = entry_obj.get("active") {
                    let is_active = active.as_bool().ok_or_else(|| {
                        format!("{LABEL}: key entry #{idx} field \"active\" must be boolean")
                    })?;
                    if !is_active {
                        continue;
                    }
                }
                let key_id = entry_obj
                    .get("key_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| format!("{LABEL}: key entry #{idx} missing string \"key_id\""))?
                    .to_string();
                let key_field = entry_obj
                    .get("public_key_hex")
                    .or_else(|| entry_obj.get("public_key"))
                    .ok_or_else(|| {
                        format!(
                            "{LABEL}: key entry #{idx} ({key_id:?}) missing \"public_key_hex\" or \"public_key\""
                        )
                    })?;
                let public_key = decode_json_public_key(&key_id, key_field, LABEL)?;
                anchors.push(TrustStoreAnchorInput { key_id, public_key });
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
/// Falha fechada quando o conjunto de chaves é vazio ou contém chave malformada.
pub fn parse_trust_store_json(raw: &str) -> Result<TrustStore, String> {
    parse_trust_store_json_with_options(raw, TrustStoreLoadOptions::compat())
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
    let bundle_value = arkhe_verify_core::parse_json_value_no_duplicate_keys(bundle_raw.as_bytes())
        .map_err(|e| format!("invalid signed policy bundle JSON: {e}"))?;
    let bundle: SignedPolicyBundle = serde_json::from_value(bundle_value)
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
            let ctx_value =
                arkhe_verify_core::parse_json_value_no_duplicate_keys(raw.as_bytes())
                    .map_err(|e| format!("invalid authenticated policy context JSON: {e}"))?;
            let ctx: AuthenticatedPolicyContext = serde_json::from_value(ctx_value)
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
