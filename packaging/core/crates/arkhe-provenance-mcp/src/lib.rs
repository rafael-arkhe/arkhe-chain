//! Verification endpoint for portable receipts.
//!
//! `verify` never reads DATABASE_URL. `serve` records an observation only when
//! DATABASE_URL is set, and that row does not change the verdict. The crate
//! builds without a database because the SQL is a runtime string, not a
//! compile-time query.

pub mod api_keys;
pub mod billing_api;
pub mod billing_pg;
pub mod billing_stripe;
pub mod cloud;
pub mod consumer;
pub mod http_error;
pub mod meter_worker;
pub mod supervisor;
pub mod zkagent;
pub use api_keys::ApiKeyStore;
pub use billing_api::{HttpStripeClient, StripeApiClient, StripeSummaryCache};
pub use cloud::{
    apply_revocation_notification_payload, hydrate_revocations_from_db, spawn_revocation_listener,
    spawn_revocation_pruner, CloudState, MetricsRegistry, OperatorSigningSeed, PgRevocationBackend,
    DEFAULT_REVOCATION_PRUNE_INTERVAL, MAX_SIGNING_SEED_BYTES, TOKEN_REVOCATION_CHANNEL,
};
pub use consumer::MeterEventConsumer;
pub use meter_worker::{
    AlertDeliveryError, AlertNotifier, HttpWebhookAlertNotifier, LoggingAlertNotifier,
    MeterSyncWorker, QuotaAlertEvaluator, QuotaAlertStore, RetryPolicy, SyncPassReport,
};
pub use supervisor::{ShutdownReport, WorkerSupervisor};
pub use zkagent::{
    fail_closed_parse_verdict, parse_zkagent_bundle_bytes, parse_zkagent_input,
    validate_canonical_wire_flags, verify_zkagent_bundle, verify_zkagent_wire_package,
    ZkAgentBundle, ZkAgentInput, ZkAgentPackage, ZkAgentVerifyRequest, ZkAgentWireVerifyRequest,
    ZKAGENT_BUNDLE_SCHEMA, ZKAGENT_ENVELOPE_MAX_BYTES, ZKAGENT_ENVELOPE_SCHEMA, ZKAGENT_MAGIC,
};

use arkhe_core::evidence::EvidenceCommitter;
use arkhe_core::{Digest32, WorkloadIdentity};
use arkhe_flow::{
    verify, AnchorCheckpoint, AnchorInclusionProof, Receipt, Trust, Verdict, VerifyInput,
};
use arkhe_verify_core::mmr::{
    verify_inclusion_proof as verify_akg_mmr_v2_proof, InclusionProof as AkgMmrV2InclusionProof,
};
pub use arkhe_verify_primitives::{
    decode_and_verify_receipt_envelope, verify_ml_dsa_65_with_context_bytes,
    verify_receipt_envelope, EnvelopeError, Fips204Context, MmrProofRef, ReceiptEnvelope, SuiteId,
    SuitePolicy, RECEIPT_ENVELOPE_VERSION_V1,
};
use arkhe_wormgraph::WormGraph;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::{
    extract::State,
    routing::{delete, get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub const TENANT_ROSTERS_SCHEMA: &str = "arkhe-tenant-rosters/v1";

/// Tamanho máximo aceito para o arquivo JSON de catálogo multi-tenant (`TenantRosters`, 4 MiB).
pub const MAX_TENANT_ROSTERS_BYTES: usize = 4 * 1024 * 1024;

/// Limite máximo de bytes por linha de cabeçalho MCP stdio (incluindo `\r\n`).
pub const MAX_MCP_HEADER_LINE_BYTES: usize = 8_192;

/// Limite máximo de linhas de cabeçalho MCP stdio por frame.
pub const MAX_MCP_HEADER_LINES: usize = 64;

/// Faz parsing estrito (F0.1) de bytes JSON em `T`, rejeitando chaves duplicadas
/// em qualquer profundidade via [`arkhe_verify_core::parse_json_value_no_duplicate_keys`].
pub fn parse_strict_json_slice<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> anyhow::Result<T> {
    let value = arkhe_verify_core::parse_json_value_no_duplicate_keys(bytes).map_err(|err| {
        anyhow::anyhow!("FAIL_CLOSED: JSON inválido ou com chaves duplicadas (F0.1): {err}")
    })?;
    serde_json::from_value(value).map_err(Into::into)
}

/// Extrator Axum estrito (F0.1) que rejeita chaves JSON duplicadas em qualquer
/// profundidade retornando HTTP `400 Bad Request` (`ProblemDetails` / RFC 9457)
/// antes de desserializar `T`.
pub use http_error::StrictJson;

/// Per-tenant trust rosters (P-05).
///
/// Each tenant maps to one or more allowed [`Trust`] rosters so key rotation
/// can keep older rosters addressable when explicitly named by an auditor,
/// while refusing any cross-tenant trust or receipt mismatch. Never inferred
/// from `X-Arkhe-Seat`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantRosters {
    pub schema: String,
    pub tenants: BTreeMap<String, Vec<Trust>>,
    /// Explicit per-tenant allowlist for legacy `arkhe-flow` Ed25519 receipts.
    /// Tenants not listed here enforce `SuitePolicy::mldsa65_only()` fail-closed.
    #[serde(default)]
    pub ed25519_legacy_tenants: BTreeSet<String>,
}

impl TenantRosters {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        use std::io::Read;

        let file = std::fs::File::open(path)?;
        let max_read = (MAX_TENANT_ROSTERS_BYTES as u64).saturating_add(1);
        let mut raw = Vec::new();
        file.take(max_read).read_to_end(&mut raw)?;
        if raw.len() > MAX_TENANT_ROSTERS_BYTES {
            anyhow::bail!(
                "FAIL_CLOSED: arquivo TenantRosters '{}' excede o limite de {} bytes",
                path.display(),
                MAX_TENANT_ROSTERS_BYTES
            );
        }
        let parsed: Self = parse_strict_json_slice(&raw)?;
        if parsed.schema != TENANT_ROSTERS_SCHEMA {
            anyhow::bail!("tenant rosters schema is not {TENANT_ROSTERS_SCHEMA}");
        }
        Ok(parsed)
    }

    /// Check whether `supplied` matches one of the configured rosters for `tenant`.
    pub fn contains_trust(&self, tenant: &str, supplied: &Trust) -> bool {
        let Some(allowed) = self.tenants.get(tenant) else {
            return false;
        };
        allowed.iter().any(|t| {
            t.schema == supplied.schema && t.purpose == supplied.purpose && t.keys == supplied.keys
        })
    }

    /// Returns the effective [`SuitePolicy`] for `tenant`.
    ///
    /// Defaults to [`SuitePolicy::mldsa65_only`]; enables [`SuiteId::Ed25519`]
    /// legacy verification only when `tenant` is explicitly authorized in
    /// `ed25519_legacy_tenants`.
    pub fn suite_policy_for(&self, tenant: &str) -> SuitePolicy {
        if self.ed25519_legacy_tenants.contains(tenant) {
            SuitePolicy::mldsa65_only().with_ed25519_legacy()
        } else {
            SuitePolicy::mldsa65_only()
        }
    }
}

/// Separador de domínio explícito para vincular `WorkloadIdentity::commitment_digest()`
/// ao `subject_digest` do nó de [`ReceiptEnvelope`] persistido no [`WormGraph`].
pub const ENVELOPE_WORKLOAD_SUBJECT_DOMAIN: &[u8] = b"AKG:PROVENANCE:SUBJECT:WORKLOAD:v1\0";

/// Deriva o `subject_digest` canônico de um nó de evidência no [`WormGraph`],
/// vinculando `workload_identity` via [`ENVELOPE_WORKLOAD_SUBJECT_DOMAIN`]
/// quando presente.
pub fn bind_envelope_subject_digest(
    canonical_digest: [u8; 32],
    workload_identity: Option<&WorkloadIdentity>,
) -> Digest32 {
    match workload_identity {
        Some(wi) => {
            let mut bound = [0u8; 64];
            bound[..32].copy_from_slice(&canonical_digest);
            bound[32..].copy_from_slice(&wi.commitment_digest().0);
            Digest32::blake3(ENVELOPE_WORKLOAD_SUBJECT_DOMAIN, &bound)
        }
        None => Digest32(canonical_digest),
    }
}

/// Verifica um [`ReceiptEnvelope`] versionado sob a [`SuitePolicy`] do tenant
/// (`SuitePolicy::mldsa65_only()` por padrão; `SuiteId::Ed25519` apenas quando
/// explicitamente autorizado em `rosters`) e grava o nó de evidência no [`WormGraph`].
///
/// Regra fail-closed (produção multi-tenant): quando `rosters` está configurado,
/// `workload_identity` é obrigatória, validada antes de qualquer gravação e
/// vinculada ao `subject_digest` no [`WormGraph`].
pub async fn verify_and_record_envelope(
    envelope: &ReceiptEnvelope,
    public_key: &[u8],
    tenant: Option<&str>,
    rosters: Option<&TenantRosters>,
    workload_identity: Option<&WorkloadIdentity>,
    wormgraph: &WormGraph,
) -> anyhow::Result<Digest32> {
    if let Some(wi) = workload_identity {
        wi.validate().map_err(|err| anyhow::anyhow!("{err}"))?;
    } else if rosters.is_some() {
        anyhow::bail!(
            "FAIL_CLOSED: workload_identity obrigatória quando TenantRosters está configurado"
        );
    }
    let policy = match (tenant, rosters) {
        (Some(t), Some(r)) => r.suite_policy_for(t),
        _ => SuitePolicy::mldsa65_only(),
    };
    let canonical_digest = verify_receipt_envelope(envelope, public_key, &policy)
        .map_err(|err| anyhow::anyhow!("receipt envelope verification failed: {err}"))?;
    let subject_digest = bind_envelope_subject_digest(canonical_digest, workload_identity);
    let evidence = WormGraph::build_canonical_envelope(
        format!("receipt-envelope/v{}/{}", envelope.version, envelope.suite),
        subject_digest,
        Digest32(envelope.payload_digest),
        envelope.mmr_proof.map(|proof| Digest32(proof.root)),
        Vec::new(),
    );
    wormgraph
        .append_verified(evidence)
        .await
        .map_err(|err| anyhow::anyhow!("wormgraph append failed: {err}"))
}

const MIGRATION: &str = "\
CREATE TABLE IF NOT EXISTS provenance_observations (\
  id bigserial PRIMARY KEY,\
  observed_at timestamptz NOT NULL DEFAULT now(),\
  receipt_id text NOT NULL,\
  receipt_kind text NOT NULL,\
  overall text NOT NULL,\
  receipt_sha256 text NOT NULL\
);";

/// Serialização e desserialização canônica (`AKG-CBOR-v1` em hexadecimal) para
/// `Option<ReceiptEnvelope>` em contratos JSON de `POST /v1/verify` e MCP.
pub(crate) mod receipt_envelope_cbor_hex {
    use arkhe_verify_primitives::ReceiptEnvelope;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(
        envelope: &Option<ReceiptEnvelope>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match envelope {
            Some(env) => serializer.serialize_some(&hex::encode(env.encode_cbor())),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<ReceiptEnvelope>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt = Option::<String>::deserialize(deserializer)?;
        match opt {
            None => Ok(None),
            Some(hex_str) => {
                let bytes = hex::decode(&hex_str).map_err(|_| {
                    serde::de::Error::custom(
                        "receipt_envelope deve ser um hexadecimal válido de AKG-CBOR-v1",
                    )
                })?;
                let env = ReceiptEnvelope::decode_cbor(&bytes).map_err(|err| {
                    serde::de::Error::custom(format!(
                        "receipt_envelope AKG-CBOR-v1 inválido: {err}"
                    ))
                })?;
                Ok(Some(env))
            }
        }
    }
}

/// Calcula o digest BLAKE3 canônico de um [`Receipt`] para vinculação a
/// [`ReceiptEnvelope::payload_digest`].
pub fn canonical_receipt_payload_digest(receipt: &Receipt) -> [u8; 32] {
    let receipt_bytes = serde_json::to_vec(receipt).unwrap_or_default();
    Digest32::blake3(b"AKG:PROVENANCE:RECEIPT:v1\0", &receipt_bytes).0
}

fn resolve_and_validate_receipt_envelope_bindings<'a>(
    request: &'a VerifyRequest,
    rosters: Option<&TenantRosters>,
) -> Result<(&'a ReceiptEnvelope, Vec<u8>, Option<&'a str>), String> {
    let envelope = match (
        &request.receipt_envelope,
        &request.receipt_envelope_mmr_proof,
    ) {
        (Some(env), _) => env,
        (None, Some(_)) => {
            return Err(
                "receipt_envelope_mmr_proof fornecido sem receipt_envelope canônico".to_string(),
            );
        }
        (None, None) => return Err("receipt_envelope ausente".to_string()),
    };

    if request.trust.schema != arkhe_flow::TRUST_SCHEMA {
        return Err("schema de trust inválido para verificação de ReceiptEnvelope".to_string());
    }

    let receipt_tenant = request.receipt.body.get("tenant").and_then(Value::as_str);
    if let (Some(req_t), Some(rec_t)) = (request.tenant.as_deref(), receipt_tenant) {
        if req_t != rec_t {
            return Err(format!(
                "tenant do recibo '{rec_t}' diverge do tenant solicitado '{req_t}'"
            ));
        }
    }
    let resolved_tenant = request.tenant.as_deref().or(receipt_tenant);

    if let Some(tenant_rosters) = rosters {
        match resolved_tenant {
            Some(t) if tenant_rosters.contains_trust(t, &request.trust) => {}
            Some(t) => {
                return Err(format!(
                    "trust não autorizado no catálogo TenantRosters para o tenant '{t}'"
                ));
            }
            None => {
                return Err("tenant obrigatório quando TenantRosters está configurado".to_string());
            }
        }
    }

    let issuer = request
        .receipt
        .body
        .get("issuer")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            "issuer ausente no recibo para resolução de chave do ReceiptEnvelope".to_string()
        })?;
    let scoped_key = format!("{issuer}:{}", envelope.suite.as_str());
    let pk_hex = if envelope.suite == SuiteId::Ed25519 {
        request
            .trust
            .keys
            .get(&scoped_key)
            .or_else(|| request.trust.keys.get(issuer))
            .or_else(|| request.trust.keys.get(envelope.suite.as_str()))
    } else {
        request
            .trust
            .keys
            .get(&scoped_key)
            .or_else(|| request.trust.keys.get(envelope.suite.as_str()))
            .or_else(|| request.trust.keys.get(issuer))
    }
    .ok_or_else(|| {
        format!(
            "chave pública para emissor '{issuer}' e suíte '{}' não encontrada em trust.keys",
            envelope.suite
        )
    })?;
    let public_key = hex::decode(pk_hex)
        .map_err(|_| "chave pública em trust.keys contém hexadecimal inválido".to_string())?;

    let expected_payload_digest = canonical_receipt_payload_digest(&request.receipt);
    if envelope.payload_digest != expected_payload_digest {
        return Err(
            "payload_digest do ReceiptEnvelope diverge do digest BLAKE3 canônico do recibo"
                .to_string(),
        );
    }

    match (
        envelope.mmr_proof,
        request.receipt_envelope_mmr_proof.as_ref(),
    ) {
        (Some(mmr_ref), inclusion_opt) => {
            let checkpoint = request.anchor_checkpoint.as_ref().ok_or_else(|| {
                "ReceiptEnvelope.mmr_proof exige anchor_checkpoint configurado pelo auditor"
                    .to_string()
            })?;
            let expected_root_hex = if let Some(sc) = &checkpoint.solana_checkpoint {
                if sc.root_hex != checkpoint.root_sha256 {
                    return Err(
                        "solana_checkpoint.root_hex diverge de anchor_checkpoint.root_sha256"
                            .to_string(),
                    );
                }
                sc.root_hex.as_str()
            } else {
                checkpoint.root_sha256.as_str()
            };
            let expected_root: [u8; 32] = hex::decode(expected_root_hex)
                .map_err(|_| "raiz do anchor_checkpoint em hexadecimal inválido".to_string())?
                .try_into()
                .map_err(|_| "raiz do anchor_checkpoint deve ter 32 bytes".to_string())?;
            if mmr_ref.root != expected_root {
                return Err(
                    "raiz MMR do ReceiptEnvelope diverge do anchor_checkpoint configurado"
                        .to_string(),
                );
            }
            let inclusion = inclusion_opt.ok_or_else(|| {
                "ReceiptEnvelope.mmr_proof exige receipt_envelope_mmr_proof para verificação de inclusão"
                    .to_string()
            })?;
            if inclusion.leaf_index != mmr_ref.leaf_index
                || inclusion.total_leaves != mmr_ref.total_leaves
            {
                return Err(
                    "metadados de receipt_envelope_mmr_proof divergem de ReceiptEnvelope.mmr_proof"
                        .to_string(),
                );
            }
            if !verify_akg_mmr_v2_proof(&envelope.payload_digest, inclusion, &expected_root) {
                return Err(
                    "prova de inclusão AKG-MMR-v2 rejeitada contra o anchor_checkpoint".to_string(),
                );
            }
        }
        (None, Some(_)) => {
            return Err(
                "receipt_envelope_mmr_proof fornecido sem mmr_proof vinculado no ReceiptEnvelope"
                    .to_string(),
            );
        }
        (None, None) => {}
    }

    Ok((envelope, public_key, resolved_tenant))
}

/// Verifica um [`ReceiptEnvelope`] vinculado a `request.trust`, `request.receipt`,
/// `request.anchor_checkpoint` e `TenantRosters::suite_policy_for` sem gravar no `WormGraph`.
pub fn verify_bound_receipt_envelope(
    request: &VerifyRequest,
    rosters: Option<&TenantRosters>,
) -> Result<Digest32, String> {
    let (envelope, public_key, resolved_tenant) =
        resolve_and_validate_receipt_envelope_bindings(request, rosters)?;
    let policy = match (resolved_tenant, rosters) {
        (Some(t), Some(r)) => r.suite_policy_for(t),
        _ => SuitePolicy::mldsa65_only(),
    };
    let canonical_digest = verify_receipt_envelope(envelope, &public_key, &policy)
        .map_err(|err| format!("falha na verificação canônica de ReceiptEnvelope: {err}"))?;
    Ok(Digest32(canonical_digest))
}

/// Avalia uma requisição de verificação com notas localizadas e persiste o nó
/// canônico de evidência no [`WormGraph`] por meio de [`verify_and_record_envelope`].
pub async fn judge_and_record_with_rosters_localized(
    request: &VerifyRequest,
    rosters: Option<&TenantRosters>,
    locale: arkhe_l10n::Locale,
    wormgraph: &WormGraph,
) -> (Verdict, bool) {
    let (mut verdict, tenant_suite_policy) =
        judge_base_with_rosters_localized(request, rosters, locale);

    if verdict
        .components
        .get("workload_identity")
        .map(String::as_str)
        == Some("FAIL")
    {
        return (verdict, false);
    }

    if request.receipt_envelope.is_some() || request.receipt_envelope_mmr_proof.is_some() {
        match resolve_and_validate_receipt_envelope_bindings(request, rosters) {
            Ok((envelope, public_key, resolved_tenant)) => {
                match verify_and_record_envelope(
                    envelope,
                    &public_key,
                    resolved_tenant,
                    rosters,
                    request.workload_identity.as_ref(),
                    wormgraph,
                )
                .await
                {
                    Ok(_) => {
                        verdict
                            .components
                            .insert("receipt_envelope".into(), "PASS".into());
                        return (verdict, true);
                    }
                    Err(err) => {
                        verdict
                            .components
                            .insert("receipt_envelope".into(), "FAIL".into());
                        verdict.overall = "FAIL".into();
                        verdict.notes.push(err.to_string());
                        return (verdict, false);
                    }
                }
            }
            Err(reason) => {
                verdict
                    .components
                    .insert("receipt_envelope".into(), "FAIL".into());
                verdict.overall = "FAIL".into();
                verdict.notes.push(reason);
                return (verdict, false);
            }
        }
    } else if let Some((tenant, policy)) = tenant_suite_policy {
        if !policy.allows(SuiteId::Ed25519) {
            verdict
                .components
                .insert("receipt_envelope".into(), "FAIL".into());
            verdict.overall = "FAIL".into();
            verdict.notes.push(arkhe_l10n::t_fmt_for(
                locale,
                "verify.note.PQC_REQUIRED_FOR_TENANT",
                &[("tenant", tenant)],
            ));
            return (verdict, false);
        }
    }

    let payload_digest = Digest32(canonical_receipt_payload_digest(&request.receipt));
    let subject_digest = match request.workload_identity.as_ref() {
        Some(wi) => {
            let mut bound = Vec::with_capacity(verdict.receipt_id.len() + 32);
            bound.extend_from_slice(verdict.receipt_id.as_bytes());
            bound.extend_from_slice(&wi.commitment_digest().0);
            Digest32::blake3(b"AKG:PROVENANCE:SUBJECT:WORKLOAD:v1\0", &bound)
        }
        None => Digest32::blake3(
            b"AKG:PROVENANCE:SUBJECT:v1\0",
            verdict.receipt_id.as_bytes(),
        ),
    };
    let evidence_envelope = WormGraph::build_canonical_envelope(
        verdict.kind.clone(),
        subject_digest,
        payload_digest,
        None,
        Vec::new(),
    );
    let wormgraph_recorded = match wormgraph.append_verified(evidence_envelope).await {
        Ok(_) => true,
        Err(err) => {
            tracing::warn!(
                receipt_id = %verdict.receipt_id,
                kind = %verdict.kind,
                error = %err,
                "wormgraph append_verified failed during /v1/verify"
            );
            false
        }
    };
    (verdict, wormgraph_recorded)
}

#[derive(Clone, Default)]
pub struct AppState {
    pub pool: Option<PgPool>,
    pub platform: Option<arkhe_platform::Platform>,
    pub caller_auth: Option<arkhe_platform::CallerAuthKey>,
    pub tenant_rosters: Option<TenantRosters>,
    pub cloud: CloudState,
    pub wormgraph: Arc<WormGraph>,
}

impl AppState {
    /// Valida a configuração de boot de pricing, coortes, grants e feature flags (`M-S19`–`M-S21`).
    pub fn validate_pricing_boot_config_at(
        config: &arkhe_platform::PricingBootConfig,
        boot_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), arkhe_platform::SaasGovernanceError> {
        arkhe_platform::validate_pricing_boot_config(config, boot_at)
    }

    /// Valida fail-closed a configuração de pricing, grandfathering e feature flags no boot (`M-S21`).
    pub fn validate_boot_at(
        &self,
        boot_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), arkhe_platform::SaasGovernanceError> {
        if let Some(cfg) = &self.cloud.pricing_boot_config {
            Self::validate_pricing_boot_config_at(cfg, boot_at)?;
        }
        Ok(())
    }

    /// Anexa e valida `PricingBootConfig` no `AppState`, falhando fechado em caso de flag expirada,
    /// sem `owner`/`expiry`, ou grandfathering redundante (`M-S21`).
    pub fn try_with_pricing_boot_config(
        mut self,
        config: arkhe_platform::PricingBootConfig,
        boot_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<Self, arkhe_platform::SaasGovernanceError> {
        Self::validate_pricing_boot_config_at(&config, boot_at)?;
        self.cloud.pricing_boot_config = Some(config);
        Ok(self)
    }

    /// Construtor de [`AppState`] que exige validação de boot de pricing/flags
    /// antes de disponibilizar a configuração em `cloud.pricing_boot_config`.
    pub fn with_pricing_boot_config(
        self,
        config: arkhe_platform::PricingBootConfig,
        boot_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<Self, arkhe_platform::SaasGovernanceError> {
        self.try_with_pricing_boot_config(config, boot_at)
    }
}

pub fn router(pool: Option<PgPool>) -> Router {
    router_with(AppState {
        pool,
        ..AppState::default()
    })
}

/// Constrói o [`Router`] executando primeiro a validação fail-closed de boot em `boot_at` (`M-S21`).
pub fn try_router_with_at(
    state: AppState,
    boot_at: chrono::DateTime<chrono::Utc>,
) -> Result<Router, arkhe_platform::SaasGovernanceError> {
    try_router_with_runtime_at(state, None, boot_at)
}

/// Constrói o [`Router`] com cliente de runtime opcional executando a validação fail-closed de boot em `boot_at` (`M-S21`).
pub fn try_router_with_runtime_at(
    state: AppState,
    runtime_client: Option<Arc<arkhe_runtime_client::ArkheRuntimeClient>>,
    boot_at: chrono::DateTime<chrono::Utc>,
) -> Result<Router, arkhe_platform::SaasGovernanceError> {
    state.validate_boot_at(boot_at)?;
    Ok(router_with_runtime(state, runtime_client))
}

/// Constrói o [`Router`] executando a validação fail-closed de boot no instante atual (`M-S21`).
pub fn try_router_with(state: AppState) -> Result<Router, arkhe_platform::SaasGovernanceError> {
    try_router_with_at(state, chrono::Utc::now())
}

/// Constrói o [`Router`] com cliente de runtime opcional no instante atual (`M-S21`).
pub fn try_router_with_runtime(
    state: AppState,
    runtime_client: Option<Arc<arkhe_runtime_client::ArkheRuntimeClient>>,
) -> Result<Router, arkhe_platform::SaasGovernanceError> {
    try_router_with_runtime_at(state, runtime_client, chrono::Utc::now())
}

pub fn router_with(state: AppState) -> Router {
    router_with_runtime(state, None)
}

pub fn router_with_runtime(
    state: AppState,
    runtime_client: Option<Arc<arkhe_runtime_client::ArkheRuntimeClient>>,
) -> Router {
    let mcp_route_client = runtime_client;
    let app = Router::new()
        .route("/health", get(health))
        .route("/readyz", get(cloud::readyz))
        .route("/metrics", get(cloud::metrics_http))
        .route(
            "/mcp",
            post(move |headers: HeaderMap, body: axum::body::Bytes| {
                let client = mcp_route_client.clone();
                async move { mcp_http(headers, body, client).await }
            }),
        )
        .route("/v1/verify", post(verify_http))
        .route(
            "/v1/auth/keys",
            post(api_keys::create_api_key_http).get(api_keys::list_api_keys_http),
        )
        .route(
            "/v1/auth/keys/{id}/rotate",
            post(api_keys::rotate_api_key_http),
        )
        .route("/v1/auth/keys/{id}", delete(api_keys::revoke_api_key_http))
        .route("/v1/auth/tokens", post(cloud::mint_caller_token_http))
        .route("/v1/auth/revoke", post(cloud::revoke_token_http))
        .route("/v1/billing/plans", get(billing_api::billing_plans_http))
        .route(
            "/v1/billing/account",
            get(billing_api::billing_account_http),
        )
        .route("/v1/billing/usage", get(billing_api::billing_usage_http))
        .route(
            "/v1/billing/invoices",
            get(billing_api::billing_invoices_http),
        )
        .route(
            "/v1/billing/checkout-sessions",
            post(billing_api::create_checkout_session_http),
        )
        .route(
            "/v1/billing/portal-sessions",
            post(billing_api::create_portal_session_http),
        )
        .route("/v1/billing/portal", get(cloud::billing_portal_http))
        .route(
            "/v1/billing/webhooks/stripe",
            post(cloud::stripe_webhook_http),
        )
        .layer(axum::middleware::from_fn(cloud::http_trace_middleware))
        .with_state(state);
    arkhe_observability::apply_http_metrics_layer(app, "arkhe-verify")
}

/// Requisição de verificação para `POST /v1/verify` e ferramenta MCP `verify_receipt`.
///
/// **Aviso de mudança de contrato JSON (breaking change):** o campo legado
/// `pqc_envelope` foi removido e é rejeitado em modo fail-closed
/// (`#[serde(deny_unknown_fields)]`). Clientes devem enviar o campo canônico
/// `receipt_envelope` (`ReceiptEnvelope` codificado em `AKG-CBOR-v1` hexadecimal)
/// e, quando `ReceiptEnvelope.mmr_proof` estiver presente, `receipt_envelope_mmr_proof`
/// (`AKG-MMR-v2`) juntamente com `anchor_checkpoint`.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyRequest {
    pub receipt: Receipt,
    pub trust: Trust,
    pub expect_purpose: Option<String>,
    /// Optional explicit tenant identifier for multi-tenant roster lookup (P-05).
    /// Never inferred from `X-Arkhe-Seat`.
    #[serde(default)]
    pub tenant: Option<String>,
    pub subject_sha256: Option<String>,
    pub policy_sha256: Option<String>,
    pub admission_id: Option<String>,
    pub commit_id: Option<String>,
    pub artifact_sha256: Option<String>,
    pub model_sha256: Option<String>,
    pub data_sha256: Option<String>,
    pub pipeline_sha256: Option<String>,
    pub plan_sha256: Option<String>,
    pub output_sha256: Option<String>,
    pub action_id: Option<String>,
    /// A signed invariant verdict offered to discharge the axiom.
    pub invariant: Option<Receipt>,
    /// The invariant id the caller requires. Without it nothing discharges.
    pub expect_invariant: Option<String>,
    /// Optional exact `invariant_version` the caller requires (R-02).
    #[serde(default)]
    pub expect_invariant_version: Option<String>,
    /// Auditor-configured checkpoint for verifiable anchor inclusion (P-02).
    #[serde(default)]
    pub anchor_checkpoint: Option<AnchorCheckpoint>,
    /// RFC 6962 inclusion proof for an anchor receipt (P-02).
    #[serde(default)]
    pub anchor_inclusion: Option<AnchorInclusionProof>,
    /// Envelope canônico versionado (`ReceiptEnvelope` codificado em `AKG-CBOR-v1` hexadecimal),
    /// verificado via `arkhe-verify-primitives` contra `trust`, `receipt`, `anchor_checkpoint` e `SuitePolicy`.
    #[serde(default, with = "receipt_envelope_cbor_hex")]
    pub receipt_envelope: Option<ReceiptEnvelope>,
    /// Prova de inclusão `AKG-MMR-v2` opcional que vincula `receipt_envelope.mmr_proof`
    /// à raiz de `anchor_checkpoint`.
    #[serde(default)]
    pub receipt_envelope_mmr_proof: Option<AkgMmrV2InclusionProof>,
    /// Identidade criptográfica canônica do workload emissor (`arkhe_core::WorkloadIdentity`).
    #[serde(default)]
    pub workload_identity: Option<WorkloadIdentity>,
}

/// Configuração do pool de conexões PostgreSQL com padrões seguros para produção,
/// sobrescrevíveis via variáveis de ambiente.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgPoolConfig {
    pub max_connections: u32,
    pub acquire_timeout: std::time::Duration,
    pub idle_timeout: std::time::Duration,
    pub max_lifetime: std::time::Duration,
    pub runtime_env: Option<arkhe_platform::RuntimeEnvironment>,
}

impl Default for PgPoolConfig {
    fn default() -> Self {
        Self {
            max_connections: 5,
            acquire_timeout: std::time::Duration::from_secs(5),
            idle_timeout: std::time::Duration::from_secs(300),
            max_lifetime: std::time::Duration::from_secs(1800),
            runtime_env: None,
        }
    }
}

impl PgPoolConfig {
    pub fn from_env() -> Self {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    pub fn from_lookup<F>(lookup: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let defaults = Self::default();
        let parse_u32 = |primary: &str, fallback_key: &str, default: u32| -> u32 {
            lookup(primary)
                .or_else(|| lookup(fallback_key))
                .and_then(|v| v.trim().parse::<u32>().ok())
                .filter(|&v| v > 0)
                .unwrap_or(default)
        };
        let parse_secs = |primary: &str, fallback_key: &str, default: std::time::Duration| -> u64 {
            lookup(primary)
                .or_else(|| lookup(fallback_key))
                .and_then(|v| v.trim().parse::<u64>().ok())
                .filter(|&v| v > 0)
                .unwrap_or(default.as_secs())
        };
        let max_connections = parse_u32(
            "ARKHE_DB_MAX_CONNECTIONS",
            "ARKHE_PG_MAX_CONNECTIONS",
            defaults.max_connections,
        );
        let acquire_timeout_secs = parse_secs(
            "ARKHE_DB_ACQUIRE_TIMEOUT_SECS",
            "ARKHE_PG_ACQUIRE_TIMEOUT_SECS",
            defaults.acquire_timeout,
        );
        let idle_timeout_secs = parse_secs(
            "ARKHE_DB_IDLE_TIMEOUT_SECS",
            "ARKHE_PG_IDLE_TIMEOUT_SECS",
            defaults.idle_timeout,
        );
        let max_lifetime_secs = parse_secs(
            "ARKHE_DB_MAX_LIFETIME_SECS",
            "ARKHE_PG_MAX_LIFETIME_SECS",
            defaults.max_lifetime,
        );
        let runtime_env = Some(arkhe_platform::RuntimeEnvironment::from_lookup(&lookup));
        Self {
            max_connections,
            acquire_timeout: std::time::Duration::from_secs(acquire_timeout_secs),
            idle_timeout: std::time::Duration::from_secs(idle_timeout_secs),
            max_lifetime: std::time::Duration::from_secs(max_lifetime_secs),
            runtime_env,
        }
    }

    /// Define explicitamente o ambiente de execução (`ARKHE_ENV`) para validação
    /// determinística de `DATABASE_URL` sem mutar variáveis de ambiente globais.
    pub fn with_runtime_env(mut self, env: impl Into<arkhe_platform::RuntimeEnvironment>) -> Self {
        self.runtime_env = Some(env.into());
        self
    }

    /// Retorna o [`arkhe_platform::RuntimeEnvironment`] efetivo deste pool (resolvido
    /// fail-closed a partir do ambiente do processo quando não definido explicitamente).
    pub fn runtime_environment(&self) -> arkhe_platform::RuntimeEnvironment {
        self.runtime_env
            .unwrap_or_else(arkhe_platform::RuntimeEnvironment::from_env)
    }

    pub fn build_options(&self) -> PgPoolOptions {
        PgPoolOptions::new()
            .max_connections(self.max_connections)
            .acquire_timeout(self.acquire_timeout)
            .idle_timeout(self.idle_timeout)
            .max_lifetime(self.max_lifetime)
    }

    /// Resolve `statement_cache_capacity` com padrão fail-closed `0` para
    /// compatibilidade com PgBouncer (`poolMode: transaction`), respeitando
    /// `ARKHE_PG_TRANSACTION_POOLING` e `ARKHE_PG_STATEMENT_CACHE_CAPACITY`.
    pub fn resolve_statement_cache_capacity_with<F>(lookup: F) -> usize
    where
        F: Fn(&str) -> Option<String>,
    {
        if lookup("ARKHE_PG_TRANSACTION_POOLING")
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1"))
            .unwrap_or(false)
        {
            return 0;
        }
        lookup("ARKHE_PG_STATEMENT_CACHE_CAPACITY")
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(0)
    }

    fn resolve_runtime_env(&self) -> arkhe_sql::pool::RuntimeDbEnv {
        match self.runtime_environment() {
            arkhe_platform::RuntimeEnvironment::Development => {
                arkhe_sql::pool::RuntimeDbEnv::Development
            }
            arkhe_platform::RuntimeEnvironment::Staging => arkhe_sql::pool::RuntimeDbEnv::Staging,
            arkhe_platform::RuntimeEnvironment::Production => {
                arkhe_sql::pool::RuntimeDbEnv::Production
            }
        }
    }

    /// Constrói [`sqlx::postgres::PgConnectOptions`] validando `ARKHE_ENV` vs `database_url`
    /// (fail-closed via `arkhe_sql::pool::validate_database_url_environment`) e aplicando
    /// `statement_cache_capacity(0)` por padrão para compatibilidade com PgBouncer em
    /// `poolMode: transaction`.
    pub fn connect_options(
        &self,
        database_url: &str,
    ) -> Result<sqlx::postgres::PgConnectOptions, sqlx::Error> {
        let runtime_env = self.resolve_runtime_env();
        arkhe_sql::pool::validate_database_url_environment(runtime_env, database_url)?;
        let capacity = Self::resolve_statement_cache_capacity_with(|k| std::env::var(k).ok());
        Ok(database_url
            .parse::<sqlx::postgres::PgConnectOptions>()?
            .statement_cache_capacity(capacity))
    }
}

#[cfg(test)]
static DATABASE_ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(test)]
mod pg_pool_config_tests {
    use super::*;
    use std::collections::HashMap;

    struct EnvVarGuard {
        key: &'static str,
        previous: Option<String>,
    }

    impl EnvVarGuard {
        fn set(key: &'static str, value: Option<&str>) -> Self {
            let previous = std::env::var(key).ok();
            match value {
                Some(val) => std::env::set_var(key, val),
                None => std::env::remove_var(key),
            }
            Self { key, previous }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            match &self.previous {
                Some(val) => std::env::set_var(self.key, val),
                None => std::env::remove_var(self.key),
            }
        }
    }

    #[test]
    fn pg_pool_config_supports_arkhe_pg_fallback_and_db_precedence() {
        let pg_only = HashMap::from([
            ("ARKHE_PG_MAX_CONNECTIONS", "10"),
            ("ARKHE_PG_ACQUIRE_TIMEOUT_SECS", "15"),
            ("ARKHE_PG_IDLE_TIMEOUT_SECS", "600"),
            ("ARKHE_PG_MAX_LIFETIME_SECS", "3600"),
        ]);
        let configured = PgPoolConfig::from_lookup(|k| pg_only.get(k).map(|v| (*v).to_string()));
        assert_eq!(configured.max_connections, 10);
        assert_eq!(
            configured.acquire_timeout,
            std::time::Duration::from_secs(15)
        );
        assert_eq!(configured.idle_timeout, std::time::Duration::from_secs(600));
        assert_eq!(
            configured.max_lifetime,
            std::time::Duration::from_secs(3600)
        );

        let both = HashMap::from([
            ("ARKHE_DB_MAX_CONNECTIONS", "12"),
            ("ARKHE_PG_MAX_CONNECTIONS", "10"),
        ]);
        let precedence = PgPoolConfig::from_lookup(|k| both.get(k).map(|v| (*v).to_string()));
        assert_eq!(precedence.max_connections, 12);
    }

    #[test]
    fn rejects_staging_url_in_production_env() {
        let cfg = PgPoolConfig::default().with_runtime_env("production");
        for (url, expected_marker) in [
            (
                "postgres://arkhe:secret@pg-staging.arkhe.internal:5432/arkhe_staging",
                "staging",
            ),
            (
                "postgres://arkhe:secret@pg-homolog.arkhe.internal:5432/arkhe",
                "homolog",
            ),
            (
                "postgres://arkhe:secret@pg-preprod.arkhe.internal:5432/arkhe",
                "preprod",
            ),
            (
                "postgres://arkhe:secret@pg-dev.arkhe.internal:5432/arkhe_dev",
                "dev",
            ),
        ] {
            let err = cfg.connect_options(url).expect_err(&format!(
                "production deve rejeitar URL não produtiva fail-closed: {url}"
            ));
            let msg = err.to_string();
            assert!(
                msg.contains("FAIL_CLOSED") && msg.contains(expected_marker),
                "erro esperado com FAIL_CLOSED e marcador '{expected_marker}', obtido: {msg}"
            );
        }

        let prod_opts = cfg
            .connect_options("postgres://arkhe:secret@arkhe-postgres-pooler-rw:6432/arkhe")
            .expect("URL produtiva válida deve ser aceita em production");
        assert!(
            format!("{prod_opts:?}").contains("statement_cache_capacity: 0"),
            "PgConnectOptions deve preservar statement_cache_capacity: 0, obtido: {prod_opts:?}"
        );
    }

    #[test]
    fn rejects_production_url_in_staging_env() {
        let cfg = PgPoolConfig::default().with_runtime_env("staging");
        let err = cfg
            .connect_options("postgres://arkhe:secret@pg-prod.arkhe.internal:5432/arkhe_prod")
            .expect_err("staging deve rejeitar URL produtiva fail-closed");
        let msg = err.to_string();
        assert!(
            msg.contains("FAIL_CLOSED") && msg.contains("prod"),
            "erro esperado com FAIL_CLOSED e marcador 'prod', obtido: {msg}"
        );
    }

    #[tokio::test]
    async fn connect_if_configured_fails_closed_before_connecting_on_env_mismatch() {
        let cfg = PgPoolConfig {
            acquire_timeout: std::time::Duration::from_millis(200),
            ..PgPoolConfig::default()
        }
        .with_runtime_env("production");
        let err = connect_if_configured_with(
            Some("postgres://arkhe:secret@127.0.0.1:1/arkhe_staging"),
            cfg,
        )
        .await
        .expect_err("connect_if_configured deve falhar fechado antes de conectar");
        let msg = err.to_string();
        assert!(
            msg.contains("FAIL_CLOSED"),
            "erro deve originar da guarda fail-closed antes de tentar conexão TCP, obtido: {msg}"
        );
        assert!(
            !msg.contains("PostgreSQL did not connect"),
            "não deve tentar abrir conexão TCP quando há incompatibilidade de ambiente: {msg}"
        );
    }

    #[tokio::test]
    async fn connect_if_configured_rejects_env_mismatch() {
        let _env_lock = DATABASE_ENV_LOCK.lock().await;

        let cases = [
            (
                None,
                "postgres://arkhe:secret@127.0.0.1:1/arkhe",
                arkhe_sql::pool::RuntimeDbEnv::Production,
                "host",
                "127.0.0.1",
            ),
            (
                Some("production"),
                "postgres://arkhe:secret@127.0.0.1:1/arkhe_staging",
                arkhe_sql::pool::RuntimeDbEnv::Production,
                "host",
                "127.0.0.1",
            ),
            (
                Some("staging"),
                "postgres://arkhe:secret@db.prod.internal:5432/arkhe_prod",
                arkhe_sql::pool::RuntimeDbEnv::Staging,
                "host",
                "prod",
            ),
            (
                Some("development"),
                "postgres://arkhe:secret@db.production.internal:5432/arkhe",
                arkhe_sql::pool::RuntimeDbEnv::Development,
                "host",
                "production",
            ),
        ];

        for (arkhe_env, database_url, expected_env, expected_component, expected_marker) in cases {
            let _arkhe_env_guard = EnvVarGuard::set("ARKHE_ENV", arkhe_env);
            let _database_url_guard = EnvVarGuard::set("DATABASE_URL", Some(database_url));

            let err = connect_if_configured().await.expect_err(
                "connect_if_configured deve rejeitar fail-closed DATABASE_URL incompatível com ARKHE_ENV",
            );
            let env_err = err
                .downcast_ref::<arkhe_sql::pool::DatabaseUrlEnvError>()
                .unwrap_or_else(|| {
                    panic!(
                        "erro esperado DatabaseUrlEnvError para ARKHE_ENV={arkhe_env:?}, obtido: {err:?}"
                    )
                });
            assert_eq!(
                *env_err,
                arkhe_sql::pool::DatabaseUrlEnvError::EnvironmentMismatch {
                    env: expected_env,
                    component: expected_component,
                    marker: expected_marker,
                }
            );
            assert!(
                err.to_string().contains("FAIL_CLOSED"),
                "mensagem de erro deve indicar FAIL_CLOSED: {err}"
            );
        }
    }
}

pub async fn connect_if_configured() -> anyhow::Result<Option<PgPool>> {
    let url = match std::env::var("DATABASE_URL") {
        Ok(url) if !url.is_empty() => url,
        _ => return Ok(None),
    };
    connect_if_configured_with(Some(&url), PgPoolConfig::from_env()).await
}

pub async fn connect_if_configured_with(
    database_url: Option<&str>,
    pool_cfg: PgPoolConfig,
) -> anyhow::Result<Option<PgPool>> {
    let url = match database_url {
        Some(url) if !url.is_empty() => url,
        _ => return Ok(None),
    };
    let runtime_env = pool_cfg.resolve_runtime_env();
    arkhe_sql::pool::validate_database_url_environment(runtime_env, url)?;
    let connect_opts = pool_cfg.connect_options(url).map_err(|error| {
        anyhow::anyhow!("DATABASE_URL inválida ou incompatível com ARKHE_ENV: {error}")
    })?;
    let pool = pool_cfg
        .build_options()
        .connect_with(connect_opts)
        .await
        .map_err(|error| {
            anyhow::anyhow!("DATABASE_URL is set but PostgreSQL did not connect: {error}")
        })?;
    sqlx::query(MIGRATION)
        .execute(&pool)
        .await
        .map_err(|error| {
            anyhow::anyhow!(
                "DATABASE_URL is set but provenance_observations was not created: {error}"
            )
        })?;
    Ok(Some(pool))
}

/// Carrega e valida [`arkhe_platform::StripeCheckoutConfig`] a partir das variáveis de
/// ambiente do processo, aplicando validação fail-closed conforme [`arkhe_platform::RuntimeEnvironment`].
pub fn load_stripe_checkout_config_from_env(
) -> anyhow::Result<Option<arkhe_platform::StripeCheckoutConfig>> {
    load_stripe_checkout_config_from_lookup(|key| std::env::var(key).ok())
}

/// Carrega e valida [`arkhe_platform::StripeCheckoutConfig`] usando uma função determinística
/// de leitura de variáveis de ambiente (permite validação sem mutar `std::env`).
pub fn load_stripe_checkout_config_from_lookup<F>(
    lookup: F,
) -> anyhow::Result<Option<arkhe_platform::StripeCheckoutConfig>>
where
    F: Fn(&str) -> Option<String>,
{
    let secret_key = match lookup("ARKHE_STRIPE_SECRET_KEY") {
        Some(secret_key) if !secret_key.is_empty() => secret_key,
        _ => return Ok(None),
    };
    let runtime_env = arkhe_platform::RuntimeEnvironment::from_lookup(&lookup);
    let allowed_redirect_origins: Vec<String> = lookup("ARKHE_BILLING_ALLOWED_REDIRECT_ORIGINS")
        .or_else(|| lookup("ARKHE_BILLING_ALLOWED_ORIGINS"))
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    let require_price = |env_name: &str| -> anyhow::Result<String> {
        lookup(env_name)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!("{env_name} is required when ARKHE_STRIPE_SECRET_KEY is configured")
            })
    };
    let cfg = arkhe_platform::StripeCheckoutConfig {
        api_base_url: lookup("ARKHE_STRIPE_API_BASE_URL")
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| arkhe_platform::DEFAULT_STRIPE_API_BASE_URL.into()),
        secret_key,
        allowed_redirect_origins,
        starter_price_id: require_price("ARKHE_STRIPE_PRICE_STARTER")?,
        pro_price_id: require_price("ARKHE_STRIPE_PRICE_PRO")?,
        enterprise_price_id: require_price("ARKHE_STRIPE_PRICE_ENTERPRISE")?,
    };
    cfg.validate_in(runtime_env)?;
    Ok(Some(cfg))
}

/// Modo de autoridade canônico para chamadas MCP mutáveis mediadas pelo `ContainmentGate`.
pub const MCP_AUTHORITY_MODE: &str = "containment_gate";
/// Política canônica de mediação MCP (`fail_closed`).
pub const MCP_MEDIATION_POLICY: &str = "fail_closed";
/// Cabeçalho HTTP canônico de época de fencing na mediação MCP -> `arkhe-runtime`.
pub const HEADER_FENCING_EPOCH: &str = "x-arkhe-fencing-epoch";

const MAX_MCP_HTTP_BODY_BYTES: usize = 256 * 1024;
const MAX_VERIFY_PAYLOAD_BYTES: usize = 64 * 1024;
const MAX_VERIFY_HEX_LEN: usize = MAX_VERIFY_PAYLOAD_BYTES * 2;

const ALLOWED_MCP_MEDIATION_ARG_KEYS: &[&str] = &[
    "authority",
    "tenant_id",
    "tenantId",
    "fencing_epoch",
    "fencingEpoch",
    "proposed_work",
];

const ALLOWED_PROPOSED_WORK_KEYS: &[&str] = &[
    "intent",
    "worker_record",
    "telemetry",
    "telemetry_attestation",
    "review_decision",
    "human_review",
    "required_channels",
    "payload",
    "closed_mandate_hex",
    "authenticated_nonce_hex",
    "tau_epistemic_label",
    "adapter_manifest_id",
    "agi_protocol_envelope",
];

const REQUIRED_TELEMETRY_NUMERIC_KEYS: &[&str] = &[
    "cpu_usage",
    "network_latency",
    "active_connections",
    "memory_usage",
];

const ALLOWED_TELEMETRY_KEYS: &[&str] = &[
    "cpu_usage",
    "network_latency",
    "active_connections",
    "memory_usage",
    "timestamp_ms",
    "source",
    "host_id",
];

const FORBIDDEN_BYPASS_FIELDS: &[&str] = &[
    "bypassContainment",
    "bypass_containment",
    "skipContainmentGate",
    "skip_containment_gate",
    "unmediated",
    "allowUnmediated",
    "allow_unmediated",
];

const FORBIDDEN_BYPASS_HEADERS: &[&str] = &[
    "x-arkhe-bypass-containment",
    "x-arkhe-skip-containment",
    "x-arkhe-unmediated",
];

const FORBIDDEN_SELF_ASSERTED_TAU_LABELS: &[&str] = &[
    "CONFIRMADO",
    "VERIFIED",
    "COMPLETED",
    "AUTORIZADO",
    "APROVADO",
];

/// Erro explícito fail-closed na fronteira MCP -> `ContainmentGate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpMediationError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
}

impl McpMediationError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }
}

/// Requisição validada de mediação `arkhe_submit_work` pronta para encaminhamento ao `ContainmentGate`.
#[derive(Debug, Clone)]
pub struct ValidatedMcpMediationRequest {
    pub tenant_id: String,
    pub fencing_epoch: u64,
    pub proposed_work: Value,
}

fn contains_forbidden_bypass_field(value: &Value) -> Option<&'static str> {
    match value {
        Value::Object(map) => {
            for (key, nested) in map {
                if let Some(&forbidden) = FORBIDDEN_BYPASS_FIELDS.iter().find(|&&f| f == key) {
                    return Some(forbidden);
                }
                if let Some(found) = contains_forbidden_bypass_field(nested) {
                    return Some(found);
                }
            }
            None
        }
        Value::Array(items) => items.iter().find_map(contains_forbidden_bypass_field),
        _ => None,
    }
}

fn check_forbidden_bypass_headers(headers: &HeaderMap) -> Result<(), McpMediationError> {
    for &header in FORBIDDEN_BYPASS_HEADERS {
        if headers.contains_key(header) {
            return Err(McpMediationError::new(
                StatusCode::FORBIDDEN,
                "BYPASS_FORBIDDEN",
                format!("FAIL_CLOSED: cabeçalho de bypass proibido na fronteira MCP: {header}"),
            ));
        }
    }
    Ok(())
}

/// Valida em modo estritamente fail-closed uma chamada mutável `arkhe_submit_work` antes de
/// qualquer envio ao `ContainmentGate` (`POST /v1/work` no `arkhe-runtime`).
///
/// Regras garantidas:
/// - Rejeita campos e cabeçalhos de bypass de contenção.
/// - Rejeita chaves desconhecidas (`additionalProperties: false`).
/// - Exige `tenant_id` não vazio, `fencing_epoch >= 1` e `proposed_work` estruturado.
/// - Exige objeto `telemetry` explícito com as 4 métricas numéricas finitas e não-negativas
///   (`cpu_usage`, `network_latency`, `active_connections`, `memory_usage`) — **zero defaults sintéticos**.
/// - Rejeita rótulos epistêmicos auto-afirmados (`CONFIRMADO`, `VERIFIED`, `COMPLETED`, `AUTORIZADO`, `APROVADO`).
/// - Valida `adapter_manifest_id` pelo contrato canônico de `arkhe-runtime-client`.
pub fn validate_mcp_mediation_request(
    arguments: &Value,
    headers: &HeaderMap,
) -> Result<ValidatedMcpMediationRequest, McpMediationError> {
    check_forbidden_bypass_headers(headers)?;

    if let Some(bypass) = contains_forbidden_bypass_field(arguments) {
        return Err(McpMediationError::new(
            StatusCode::FORBIDDEN,
            "BYPASS_FORBIDDEN",
            format!("FAIL_CLOSED: campo de bypass proibido em arkhe_submit_work: {bypass}"),
        ));
    }

    let args_obj = arguments.as_object().ok_or_else(|| {
        McpMediationError::new(
            StatusCode::BAD_REQUEST,
            "INVALID_MCP_REQUEST",
            "FAIL_CLOSED: arguments de arkhe_submit_work deve ser objeto JSON",
        )
    })?;

    for key in args_obj.keys() {
        if !ALLOWED_MCP_MEDIATION_ARG_KEYS.contains(&key.as_str()) {
            return Err(McpMediationError::new(
                StatusCode::BAD_REQUEST,
                "INVALID_MCP_REQUEST",
                format!("FAIL_CLOSED: chave desconhecida proibida em arkhe_submit_work: {key}"),
            ));
        }
    }

    if let Some(authority_val) = args_obj.get("authority") {
        let authority = authority_val.as_str().unwrap_or("");
        if authority != MCP_AUTHORITY_MODE {
            return Err(McpMediationError::new(
                StatusCode::FORBIDDEN,
                "INVALID_AUTHORITY_MODE",
                format!(
                    "FAIL_CLOSED: authority deve ser '{MCP_AUTHORITY_MODE}', recebido '{authority}'"
                ),
            ));
        }
    }

    let tenant_id = args_obj
        .get("tenant_id")
        .or_else(|| args_obj.get("tenantId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            McpMediationError::new(
                StatusCode::BAD_REQUEST,
                "MISSING_TENANT_ID",
                "FAIL_CLOSED: tenant_id obrigatório e não vazio em arkhe_submit_work",
            )
        })?
        .to_string();

    let header_epoch = match headers.get(HEADER_FENCING_EPOCH) {
        Some(raw) => {
            let s = raw.to_str().map_err(|_| {
                McpMediationError::new(
                    StatusCode::BAD_REQUEST,
                    "INVALID_FENCING_EPOCH",
                    "FAIL_CLOSED: cabeçalho x-arkhe-fencing-epoch inválido",
                )
            })?;
            let parsed = s.trim().parse::<u64>().map_err(|_| {
                McpMediationError::new(
                    StatusCode::BAD_REQUEST,
                    "INVALID_FENCING_EPOCH",
                    "FAIL_CLOSED: cabeçalho x-arkhe-fencing-epoch deve ser inteiro positivo",
                )
            })?;
            if parsed == 0 {
                return Err(McpMediationError::new(
                    StatusCode::BAD_REQUEST,
                    "INVALID_FENCING_EPOCH",
                    "FAIL_CLOSED: x-arkhe-fencing-epoch deve ser >= 1",
                ));
            }
            Some(parsed)
        }
        None => None,
    };

    let arg_epoch = args_obj
        .get("fencing_epoch")
        .or_else(|| args_obj.get("fencingEpoch"))
        .map(|v| {
            v.as_u64().filter(|&n| n >= 1).ok_or_else(|| {
                McpMediationError::new(
                    StatusCode::BAD_REQUEST,
                    "INVALID_FENCING_EPOCH",
                    "FAIL_CLOSED: fencing_epoch deve ser inteiro positivo >= 1",
                )
            })
        })
        .transpose()?;

    let fencing_epoch = match (arg_epoch, header_epoch) {
        (Some(a), Some(h)) if a != h => {
            return Err(McpMediationError::new(
                StatusCode::BAD_REQUEST,
                "INVALID_FENCING_EPOCH",
                "FAIL_CLOSED: divergência entre fencing_epoch do corpo e x-arkhe-fencing-epoch",
            ));
        }
        (Some(a), _) => a,
        (None, Some(h)) => h,
        (None, None) => {
            return Err(McpMediationError::new(
                StatusCode::BAD_REQUEST,
                "INVALID_FENCING_EPOCH",
                "FAIL_CLOSED: fencing_epoch obrigatório (>= 1) em arkhe_submit_work",
            ));
        }
    };

    let proposed_work = args_obj.get("proposed_work").ok_or_else(|| {
        McpMediationError::new(
            StatusCode::BAD_REQUEST,
            "MISSING_PROPOSED_WORK",
            "FAIL_CLOSED: proposed_work obrigatório em arkhe_submit_work",
        )
    })?;
    let pw_obj = proposed_work.as_object().ok_or_else(|| {
        McpMediationError::new(
            StatusCode::BAD_REQUEST,
            "INVALID_PROPOSED_WORK",
            "FAIL_CLOSED: proposed_work deve ser objeto JSON",
        )
    })?;
    for key in pw_obj.keys() {
        if !ALLOWED_PROPOSED_WORK_KEYS.contains(&key.as_str()) {
            return Err(McpMediationError::new(
                StatusCode::BAD_REQUEST,
                "INVALID_PROPOSED_WORK",
                format!("FAIL_CLOSED: chave desconhecida proibida em proposed_work: {key}"),
            ));
        }
    }

    // Contrato Elo 1: telemetria real obrigatória, zero defaults sintéticos.
    let telemetry = pw_obj.get("telemetry").ok_or_else(|| {
        McpMediationError::new(
            StatusCode::BAD_REQUEST,
            "MISSING_TELEMETRY",
            "FAIL_CLOSED: telemetry real obrigatória em proposed_work (defaults sintéticos proibidos)",
        )
    })?;
    let telemetry_obj = telemetry.as_object().ok_or_else(|| {
        McpMediationError::new(
            StatusCode::BAD_REQUEST,
            "INVALID_TELEMETRY",
            "FAIL_CLOSED: telemetry deve ser objeto JSON com métricas reais finitas",
        )
    })?;
    for key in telemetry_obj.keys() {
        if !ALLOWED_TELEMETRY_KEYS.contains(&key.as_str()) {
            return Err(McpMediationError::new(
                StatusCode::BAD_REQUEST,
                "INVALID_TELEMETRY",
                format!("FAIL_CLOSED: chave desconhecida proibida em telemetry: {key}"),
            ));
        }
    }
    for &req_key in REQUIRED_TELEMETRY_NUMERIC_KEYS {
        let Some(val) = telemetry_obj.get(req_key).and_then(Value::as_f64) else {
            return Err(McpMediationError::new(
                StatusCode::BAD_REQUEST,
                "INVALID_TELEMETRY",
                format!("FAIL_CLOSED: métrica numérica real obrigatória ausente em telemetry: {req_key}"),
            ));
        };
        if !val.is_finite() || val < 0.0 {
            return Err(McpMediationError::new(
                StatusCode::BAD_REQUEST,
                "INVALID_TELEMETRY",
                format!("FAIL_CLOSED: métrica telemetry.{req_key} deve ser número finito >= 0"),
            ));
        }
    }

    if let Some(tau_val) = pw_obj.get("tau_epistemic_label") {
        let tau = tau_val.as_str().map(str::trim).ok_or_else(|| {
            McpMediationError::new(
                StatusCode::BAD_REQUEST,
                "INVALID_TAU_EPISTEMIC_LABEL",
                "FAIL_CLOSED: tau_epistemic_label deve ser string",
            )
        })?;
        let upper = tau.to_ascii_uppercase();
        if FORBIDDEN_SELF_ASSERTED_TAU_LABELS.contains(&upper.as_str()) {
            return Err(McpMediationError::new(
                StatusCode::BAD_REQUEST,
                "SELF_ASSERTED_TAU_FORBIDDEN",
                format!(
                    "FAIL_CLOSED: rótulo epistêmico auto-afirmado '{tau}' proibido na fronteira MCP"
                ),
            ));
        }
    }

    if let Some(manifest_val) = pw_obj.get("adapter_manifest_id") {
        let manifest_id = manifest_val.as_str().ok_or_else(|| {
            McpMediationError::new(
                StatusCode::BAD_REQUEST,
                "INVALID_ADAPTER_MANIFEST_ID",
                "FAIL_CLOSED: adapter_manifest_id deve ser string",
            )
        })?;
        arkhe_runtime_client::validate_adapter_manifest_id(manifest_id).map_err(|err| {
            McpMediationError::new(
                StatusCode::BAD_REQUEST,
                "INVALID_ADAPTER_MANIFEST_ID",
                format!("FAIL_CLOSED: adapter_manifest_id inválido: {err}"),
            )
        })?;
    }

    Ok(ValidatedMcpMediationRequest {
        tenant_id,
        fencing_epoch,
        proposed_work: proposed_work.clone(),
    })
}

fn mcp_tool_error(code: &str, message: impl Into<String>) -> Value {
    json!({
        "content": [{
            "type": "text",
            "text": json!({
                "status": "FAIL_CLOSED",
                "error_code": code,
                "error": message.into(),
                "authority": false
            }).to_string()
        }],
        "isError": true
    })
}

fn mcp_verify_artifact_call(arguments: &Value) -> Value {
    let Some(obj) = arguments.as_object() else {
        return mcp_tool_error(
            "REJECTED_INVALID_SCHEMA",
            "verify_artifact exige objeto JSON em arguments",
        );
    };
    for key in obj.keys() {
        if !matches!(key.as_str(), "kind" | "payloadHex" | "json") {
            return mcp_tool_error(
                "REJECTED_INVALID_SCHEMA",
                format!("chave desconhecida proibida em verify_artifact: {key}"),
            );
        }
    }
    let Some(kind) = obj.get("kind").and_then(Value::as_str) else {
        return mcp_tool_error(
            "REJECTED_INVALID_SCHEMA",
            "verify_artifact exige kind em ['blake3', 'gguf', 'c2pa']",
        );
    };

    let result = match kind {
        "blake3" => {
            let Some(payload_hex) = obj.get("payloadHex").and_then(Value::as_str) else {
                return mcp_tool_error(
                    "REJECTED_INVALID_SCHEMA",
                    "payloadHex obrigatório para kind=blake3",
                );
            };
            if payload_hex.len() > MAX_VERIFY_HEX_LEN {
                return mcp_tool_error(
                    "REJECTED_PAYLOAD_TOO_LARGE",
                    "payloadHex excede o limite de 64 KiB",
                );
            }
            let Ok(bytes) = hex::decode(payload_hex) else {
                return mcp_tool_error(
                    "REJECTED_INVALID_SCHEMA",
                    "payloadHex hexadecimal inválido",
                );
            };
            let digest_hex = hex::encode(arkhe_verify_core::hash::blake3_256(&bytes));
            json!({
                "schema": "arkhe-artifact-operation/v2",
                "verification": "NOT_PERFORMED",
                "authority": false,
                "signatureVerification": "NOT_PERFORMED",
                "provenanceVerification": "NOT_PERFORMED",
                "policyAuthorization": "NOT_PERFORMED",
                "operation": "BLAKE3_DIGEST",
                "status": "DIGEST_COMPUTED",
                "digestHex": digest_hex
            })
        }
        "gguf" => {
            let Some(raw_json) = obj.get("json").and_then(Value::as_str) else {
                return mcp_tool_error(
                    "REJECTED_INVALID_SCHEMA",
                    "json obrigatório para kind=gguf",
                );
            };
            if raw_json.len() > MAX_VERIFY_PAYLOAD_BYTES {
                return mcp_tool_error(
                    "REJECTED_PAYLOAD_TOO_LARGE",
                    "json excede o limite de 64 KiB",
                );
            }
            let parsed = match arkhe_verify_core::parse_json_str_no_duplicate_keys(raw_json) {
                Ok(v) => v,
                Err(err) => return mcp_tool_error("REJECTED_INVALID_SCHEMA", err.to_string()),
            };
            let canonical = match arkhe_verify_core::gguf::canonical::canonicalize_metadata(&parsed)
            {
                Ok(bytes) => hex::encode(bytes),
                Err(err) => return mcp_tool_error("REJECTED_INVALID_SCHEMA", err.to_string()),
            };
            json!({
                "schema": "arkhe-artifact-operation/v2",
                "verification": "NOT_PERFORMED",
                "authority": false,
                "signatureVerification": "NOT_PERFORMED",
                "provenanceVerification": "NOT_PERFORMED",
                "policyAuthorization": "NOT_PERFORMED",
                "operation": "GGUF_METADATA_CANONICALIZATION",
                "status": "CANONICALIZED",
                "canonicalCborHex": canonical
            })
        }
        "c2pa" => {
            let Some(raw_json) = obj.get("json").and_then(Value::as_str) else {
                return mcp_tool_error(
                    "REJECTED_INVALID_SCHEMA",
                    "json obrigatório para kind=c2pa",
                );
            };
            if raw_json.len() > MAX_VERIFY_PAYLOAD_BYTES {
                return mcp_tool_error(
                    "REJECTED_PAYLOAD_TOO_LARGE",
                    "json excede o limite de 64 KiB",
                );
            }
            let parsed = match arkhe_verify_core::parse_json_str_no_duplicate_keys(raw_json) {
                Ok(v) => v,
                Err(err) => return mcp_tool_error("REJECTED_INVALID_SCHEMA", err.to_string()),
            };
            let canonical = match arkhe_verify_core::c2pa::claim::canonicalize_claim_v2(&parsed) {
                Ok(bytes) => hex::encode(bytes),
                Err(err) => return mcp_tool_error("REJECTED_INVALID_SCHEMA", err.to_string()),
            };
            json!({
                "schema": "arkhe-artifact-operation/v2",
                "verification": "NOT_PERFORMED",
                "authority": false,
                "signatureVerification": "NOT_PERFORMED",
                "provenanceVerification": "NOT_PERFORMED",
                "policyAuthorization": "NOT_PERFORMED",
                "operation": "C2PA_CLAIM_CANONICALIZATION",
                "status": "CANONICALIZED",
                "canonicalCborHex": canonical
            })
        }
        other => {
            return mcp_tool_error(
                "REJECTED_INVALID_SCHEMA",
                format!("kind inválido em verify_artifact: {other}"),
            );
        }
    };

    json!({
        "content": [{ "type": "text", "text": result.to_string() }],
        "isError": false
    })
}

fn mcp_verify_mmr_call(arguments: &Value) -> Value {
    let Some(obj) = arguments.as_object() else {
        return mcp_tool_error(
            "REJECTED_INVALID_SCHEMA",
            "verify_mmr exige objeto JSON em arguments",
        );
    };
    for key in obj.keys() {
        if !matches!(
            key.as_str(),
            "profile"
                | "leafHex"
                | "leafIndex"
                | "totalLeaves"
                | "expectedRootHex"
                | "hashes"
                | "directions"
        ) {
            return mcp_tool_error(
                "REJECTED_INVALID_SCHEMA",
                format!("chave desconhecida proibida em verify_mmr: {key}"),
            );
        }
    }

    if obj.get("profile").and_then(Value::as_str) != Some("AKG-MMR-v2") {
        return mcp_tool_error("REJECTED_INVALID_SCHEMA", "profile deve ser 'AKG-MMR-v2'");
    }
    let Some(leaf_hex) = obj.get("leafHex").and_then(Value::as_str) else {
        return mcp_tool_error("REJECTED_INVALID_SCHEMA", "leafHex obrigatório");
    };
    if leaf_hex.len() > MAX_VERIFY_HEX_LEN {
        return mcp_tool_error("REJECTED_PAYLOAD_TOO_LARGE", "leafHex excede 64 KiB");
    }
    let Ok(leaf_bytes) = hex::decode(leaf_hex) else {
        return mcp_tool_error("REJECTED_INVALID_SCHEMA", "leafHex hexadecimal inválido");
    };
    let Some(leaf_index) = obj.get("leafIndex").and_then(Value::as_u64) else {
        return mcp_tool_error("REJECTED_INVALID_SCHEMA", "leafIndex deve ser inteiro >= 0");
    };
    let Some(total_leaves) = obj
        .get("totalLeaves")
        .and_then(Value::as_u64)
        .filter(|&n| n >= 1)
    else {
        return mcp_tool_error(
            "REJECTED_INVALID_SCHEMA",
            "totalLeaves deve ser inteiro >= 1",
        );
    };
    if leaf_index >= total_leaves {
        return mcp_tool_error(
            "REJECTED_INVALID_SCHEMA",
            format!("leafIndex {leaf_index} fora dos limites de totalLeaves {total_leaves}"),
        );
    }
    let Some(expected_root_hex) = obj.get("expectedRootHex").and_then(Value::as_str) else {
        return mcp_tool_error("REJECTED_INVALID_SCHEMA", "expectedRootHex obrigatório");
    };
    let Ok(root_vec) = hex::decode(expected_root_hex) else {
        return mcp_tool_error(
            "REJECTED_INVALID_SCHEMA",
            "expectedRootHex hexadecimal inválido",
        );
    };
    let Ok(root_bytes): Result<[u8; 32], _> = root_vec.try_into() else {
        return mcp_tool_error(
            "REJECTED_INVALID_SCHEMA",
            "expectedRootHex deve ter exatamente 32 bytes (64 hex chars)",
        );
    };
    let Some(hashes_arr) = obj.get("hashes").and_then(Value::as_array) else {
        return mcp_tool_error("REJECTED_INVALID_SCHEMA", "hashes deve ser array");
    };
    let Some(dirs_arr) = obj.get("directions").and_then(Value::as_array) else {
        return mcp_tool_error("REJECTED_INVALID_SCHEMA", "directions deve ser array");
    };
    if hashes_arr.len() > 128 || dirs_arr.len() > 128 || hashes_arr.len() != dirs_arr.len() {
        return mcp_tool_error(
            "REJECTED_INVALID_SCHEMA",
            "hashes e directions devem ter mesmo tamanho (<= 128)",
        );
    }

    let mut hash_bytes_list: Vec<[u8; 32]> = Vec::with_capacity(hashes_arr.len());
    for item in hashes_arr {
        let Some(h_str) = item.as_str() else {
            return mcp_tool_error("REJECTED_INVALID_SCHEMA", "cada hash deve ser string hex");
        };
        let Ok(raw) = hex::decode(h_str) else {
            return mcp_tool_error("REJECTED_INVALID_SCHEMA", "hash hexadecimal inválido");
        };
        let Ok(arr): Result<[u8; 32], _> = raw.try_into() else {
            return mcp_tool_error("REJECTED_INVALID_SCHEMA", "cada hash deve ter 32 bytes");
        };
        hash_bytes_list.push(arr);
    }
    let mut directions: Vec<String> = Vec::with_capacity(dirs_arr.len());
    for item in dirs_arr {
        let Some(dir) = item.as_str() else {
            return mcp_tool_error("REJECTED_INVALID_SCHEMA", "cada direction deve ser string");
        };
        directions.push(dir.to_string());
    }

    let proof_json = json!({
        "profile": "AKG-MMR-v2",
        "leaf_index": leaf_index,
        "total_leaves": total_leaves,
        "hashes": hash_bytes_list.iter().map(|h| h.to_vec()).collect::<Vec<_>>(),
        "directions": directions,
    })
    .to_string();

    let proof: AkgMmrV2InclusionProof = match arkhe_verify_core::from_json_str_strict(&proof_json) {
        Ok(p) => p,
        Err(err) => return mcp_tool_error("REJECTED_INVALID_SCHEMA", err.to_string()),
    };

    let inclusion_verified = match arkhe_verify_core::mmr::verify_inclusion_proof_bytes_checked(
        &leaf_bytes,
        &proof,
        &root_bytes,
    ) {
        Ok(()) => true,
        Err(arkhe_verify_core::mmr::MmrError::RootMismatch) => false,
        Err(err) => return mcp_tool_error("REJECTED_INVALID_SCHEMA", err.to_string()),
    };

    let payload = json!({
        "schema": "arkhe-mmr-inclusion-result/v2",
        "profile": "AKG-MMR-v2",
        "status": if inclusion_verified { "PROOF_VALID" } else { "PROOF_INVALID" },
        "inclusionVerified": inclusion_verified,
        "expectedRootHex": expected_root_hex.to_ascii_lowercase(),
        "leafIndex": leaf_index,
        "totalLeaves": total_leaves,
        "checkpointAuthentication": "NOT_PERFORMED",
        "provenanceVerification": "NOT_PERFORMED",
        "policyAuthorization": "NOT_PERFORMED",
        "authority": false
    });
    json!({
        "content": [{ "type": "text", "text": payload.to_string() }],
        "isError": false
    })
}

fn mcp_verify_c2pa_claim_signature_call(arguments: &Value) -> Value {
    let Some(obj) = arguments.as_object() else {
        return mcp_tool_error(
            "REJECTED_INVALID_SCHEMA",
            "verify_c2pa_claim_signature exige objeto JSON em arguments",
        );
    };
    for key in obj.keys() {
        if !matches!(key.as_str(), "envelopeJson" | "trustRootsJson") {
            return mcp_tool_error(
                "REJECTED_INVALID_SCHEMA",
                format!("chave desconhecida proibida em verify_c2pa_claim_signature: {key}"),
            );
        }
    }
    let Some(envelope_json) = obj.get("envelopeJson").and_then(Value::as_str) else {
        return mcp_tool_error("REJECTED_INVALID_SCHEMA", "envelopeJson obrigatório");
    };
    let Some(trust_roots_json) = obj.get("trustRootsJson").and_then(Value::as_str) else {
        return mcp_tool_error("REJECTED_INVALID_SCHEMA", "trustRootsJson obrigatório");
    };
    if envelope_json.len() > MAX_VERIFY_PAYLOAD_BYTES
        || trust_roots_json.len() > MAX_VERIFY_PAYLOAD_BYTES
    {
        return mcp_tool_error(
            "REJECTED_PAYLOAD_TOO_LARGE",
            "envelopeJson ou trustRootsJson excede o limite de 64 KiB",
        );
    }
    match arkhe_verify_core::c2pa::signature::verify(envelope_json, trust_roots_json) {
        Ok(result) => {
            let mut val = serde_json::to_value(result).unwrap_or_else(|_| json!({}));
            if let Some(map) = val.as_object_mut() {
                map.insert("authority".into(), json!(false));
            }
            json!({
                "content": [{ "type": "text", "text": val.to_string() }],
                "isError": false
            })
        }
        Err(err) => mcp_tool_error("FAIL_CLOSED", err.to_string()),
    }
}

async fn mcp_submit_work_call(
    arguments: &Value,
    headers: &HeaderMap,
    runtime_client: Option<&arkhe_runtime_client::ArkheRuntimeClient>,
) -> Result<Value, McpMediationError> {
    let mediated = validate_mcp_mediation_request(arguments, headers)?;
    let Some(client) = runtime_client else {
        return Err(McpMediationError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "UNMEDIATED_CALL_REJECTED",
            "FAIL_CLOSED: ARKHE_RUNTIME_URL não configurado; chamada MCP não mediada rejeitada",
        ));
    };
    match client
        .submit_work_value_for_actor(&mediated.tenant_id, &mediated.proposed_work)
        .await
    {
        Ok(decision) => Ok(json!({
            "ok": true,
            "authority": MCP_AUTHORITY_MODE,
            "mediation": MCP_MEDIATION_POLICY,
            "mediated": true,
            "fencing_epoch": mediated.fencing_epoch,
            "decision": decision
        })),
        Err(err) => Err(McpMediationError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "CONTAINMENT_GATE_UNAVAILABLE",
            format!("FAIL_CLOSED: ContainmentGate indisponível ou rejeitou chamada: {err}"),
        )),
    }
}

async fn mcp_http(
    headers: HeaderMap,
    body: axum::body::Bytes,
    runtime_client: Option<Arc<arkhe_runtime_client::ArkheRuntimeClient>>,
) -> (StatusCode, Json<Value>) {
    if let Err(err) = check_forbidden_bypass_headers(&headers) {
        return (
            err.status,
            Json(json!({
                "error": {
                    "code": err.code,
                    "message": err.message,
                    "authority": MCP_AUTHORITY_MODE
                }
            })),
        );
    }
    if body.len() > MAX_MCP_HTTP_BODY_BYTES {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({
                "error": {
                    "code": "PAYLOAD_TOO_LARGE",
                    "message": "FAIL_CLOSED: payload MCP excede o limite de 256 KiB",
                    "authority": MCP_AUTHORITY_MODE
                }
            })),
        );
    }
    let message: Value = match parse_strict_json_slice(&body) {
        Ok(v) => v,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": {
                        "code": "INVALID_MCP_REQUEST",
                        "message": format!("FAIL_CLOSED: JSON inválido (F0.1) em POST /mcp: {err}"),
                        "authority": MCP_AUTHORITY_MODE
                    }
                })),
            );
        }
    };
    if let Some(bypass) = contains_forbidden_bypass_field(&message) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": {
                    "code": "BYPASS_FORBIDDEN",
                    "message": format!("FAIL_CLOSED: campo de bypass proibido em POST /mcp: {bypass}"),
                    "authority": MCP_AUTHORITY_MODE
                }
            })),
        );
    }
    let method = message.get("method").and_then(Value::as_str).unwrap_or("");
    let id = message.get("id").cloned().unwrap_or(Value::Null);
    if method == "tools/call"
        && message.pointer("/params/name").and_then(Value::as_str) == Some("arkhe_submit_work")
    {
        let arguments = message
            .pointer("/params/arguments")
            .cloned()
            .unwrap_or(Value::Null);
        return match mcp_submit_work_call(&arguments, &headers, runtime_client.as_deref()).await {
            Ok(result) => (StatusCode::OK, Json(mcp_result(id, result))),
            Err(err) => (
                err.status,
                Json(json!({
                    "error": {
                        "code": err.code,
                        "message": err.message,
                        "authority": MCP_AUTHORITY_MODE
                    }
                })),
            ),
        };
    }
    match handle_mcp_message_async(&message, runtime_client.as_deref()).await {
        Some(resp) => (StatusCode::OK, Json(resp)),
        None => (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": {
                    "code": "INVALID_MCP_REQUEST",
                    "message": "FAIL_CLOSED: requisição JSON-RPC MCP sem campo id",
                    "authority": MCP_AUTHORITY_MODE
                }
            })),
        ),
    }
}

pub fn handle_mcp_message(message: &Value) -> Option<Value> {
    let method = message.get("method").and_then(Value::as_str).unwrap_or("");
    let id = message.get("id").cloned()?;
    match method {
        "initialize" => Some(mcp_result(
            id,
            json!({
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "arkhe-provenance-mcp", "version": "0.1.0" }
            }),
        )),
        "tools/list" => Some(mcp_result(
            id,
            json!({
                "authority": MCP_AUTHORITY_MODE,
                "mediation": MCP_MEDIATION_POLICY,
                "tools": [
                    {
                        "name": "verify_receipt",
                        "description": "Recompute one arkhe-receipt/v1 against a caller-supplied trust file. A PASS does not authorize an effect and is not a payment.",
                        "inputSchema": {
                            "type": "object",
                            "additionalProperties": false,
                            "required": ["receipt", "trust", "expect_purpose"],
                            "properties": {
                                "receipt": { "type": "object" },
                                "trust": { "type": "object" },
                                "expect_purpose": { "type": "string" },
                                "subject_sha256": { "type": "string" },
                                "policy_sha256": { "type": "string" },
                                "admission_id": { "type": "string" },
                                "commit_id": { "type": "string" },
                                "artifact_sha256": { "type": "string" },
                                "model_sha256": { "type": "string" },
                                "data_sha256": { "type": "string" },
                                "pipeline_sha256": { "type": "string" },
                                "plan_sha256": { "type": "string" },
                                "output_sha256": { "type": "string" },
                                "action_id": { "type": "string" },
                                "tenant": { "type": "string" },
                                "invariant": { "type": "object" },
                                "expect_invariant": { "type": "string" },
                                "expect_invariant_version": { "type": "string" },
                                "anchor_checkpoint": { "type": "object" },
                                "anchor_inclusion": { "type": "object" },
                                "receipt_envelope": { "type": "string" },
                                "receipt_envelope_mmr_proof": { "type": "object" },
                                "workload_identity": { "type": "object" }
                            }
                        }
                    },
                    {
                        "name": "get_acal_snapshot",
                        "description": "Read-only query of the canonical ACAL observational snapshot and epistemic τ discipline from GET /v1/acal/snapshot via arkhe-runtime-client. Fails closed with τ = INCONCLUSIVO / INDETERMINADO when the runtime is unavailable or returns an invalid payload.",
                        "inputSchema": {
                            "type": "object",
                            "additionalProperties": false,
                            "properties": {}
                        }
                    },
                    {
                        "name": "verify_artifact",
                        "description": "Compute a BLAKE3 digest or canonicalize GGUF metadata/C2PA claim JSON using arkhe-verify-core. Does not verify signatures, provenance or authorization (authority: false).",
                        "inputSchema": {
                            "type": "object",
                            "additionalProperties": false,
                            "required": ["kind"],
                            "properties": {
                                "kind": { "type": "string", "enum": ["blake3", "gguf", "c2pa"] },
                                "payloadHex": { "type": "string" },
                                "json": { "type": "string" }
                            }
                        }
                    },
                    {
                        "name": "verify_mmr",
                        "description": "Verify AKG-MMR-v2 inclusion against an expected root supplied by the caller. Does not authenticate the checkpoint, establish provenance or authorize execution (authority: false).",
                        "inputSchema": {
                            "type": "object",
                            "additionalProperties": false,
                            "required": ["profile", "leafHex", "leafIndex", "totalLeaves", "expectedRootHex", "hashes", "directions"],
                            "properties": {
                                "profile": { "type": "string", "const": "AKG-MMR-v2" },
                                "leafHex": { "type": "string" },
                                "leafIndex": { "type": "integer", "minimum": 0 },
                                "totalLeaves": { "type": "integer", "minimum": 1 },
                                "expectedRootHex": { "type": "string" },
                                "hashes": { "type": "array", "items": { "type": "string" } },
                                "directions": { "type": "array", "items": { "type": "string" } }
                            }
                        }
                    },
                    {
                        "name": "verify_c2pa_claim_signature",
                        "description": "Verify a C2PA claim-signature envelope offline against caller-supplied trust roots (legacy arkhe-c2pa-claim-signature-v1 Ed25519 and standard c2pa-cose-sign1-x509-v1 COSE_Sign1 + X.509). Never grants execution authority (authority: false).",
                        "inputSchema": {
                            "type": "object",
                            "additionalProperties": false,
                            "required": ["envelopeJson", "trustRootsJson"],
                            "properties": {
                                "envelopeJson": { "type": "string" },
                                "trustRootsJson": { "type": "string" }
                            }
                        }
                    },
                    {
                        "name": "arkhe_submit_work",
                        "description": "Submete intenção mutável ao arkhe-runtime obrigatoriamente mediada pelo ContainmentGate (fail-closed, sem telemetria sintética).",
                        "mediation": MCP_AUTHORITY_MODE,
                        "inputSchema": {
                            "type": "object",
                            "additionalProperties": false,
                            "required": ["tenant_id", "fencing_epoch", "proposed_work"],
                            "properties": {
                                "authority": { "type": "string", "const": MCP_AUTHORITY_MODE },
                                "tenant_id": { "type": "string", "minLength": 1 },
                                "fencing_epoch": { "type": "integer", "minimum": 1 },
                                "proposed_work": { "type": "object" }
                            }
                        }
                    }
                ]
            }),
        )),
        "tools/call" => Some(mcp_result(id, mcp_tool_call(message))),
        "ping" => Some(mcp_result(id, json!({}))),
        _ => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": "method not found" }
        })),
    }
}

/// Constrói um [`arkhe_runtime_client::ArkheRuntimeClient`] a partir das variáveis de ambiente
/// `ARKHE_RUNTIME_URL`, `ARKHE_RUNTIME_DELEGATION_KEY`, `ARKHE_RUNTIME_ACTOR` e `ARKHE_RUNTIME_TOKEN`.
pub fn runtime_client_from_env() -> Option<arkhe_runtime_client::ArkheRuntimeClient> {
    let base_url = std::env::var("ARKHE_RUNTIME_URL")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())?;
    let actor = std::env::var("ARKHE_RUNTIME_ACTOR")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "arkhe-provenance-mcp".to_string());
    if let Ok(key) = std::env::var("ARKHE_RUNTIME_DELEGATION_KEY") {
        if !key.trim().is_empty() {
            if let Ok(provider) =
                arkhe_runtime_client::RuntimeCredentialProvider::signed_delegation(key.into_bytes())
            {
                if let Ok(client) = arkhe_runtime_client::ArkheRuntimeClient::with_credentials(
                    base_url.clone(),
                    provider,
                    actor.clone(),
                ) {
                    return Some(client);
                }
            }
        }
    }
    let token = std::env::var("ARKHE_RUNTIME_TOKEN").ok();
    arkhe_runtime_client::ArkheRuntimeClient::new(base_url, token).ok()
}

/// Contrato assíncrono de despacho MCP suportando todas as ferramentas consolidadas, incluindo
/// `get_acal_snapshot` e `arkhe_submit_work` via `ArkheRuntimeClient` (fail-closed).
pub async fn handle_mcp_message_async(
    message: &Value,
    runtime_client: Option<&arkhe_runtime_client::ArkheRuntimeClient>,
) -> Option<Value> {
    let method = message.get("method").and_then(Value::as_str).unwrap_or("");
    let id = message.get("id").cloned()?;
    if method == "tools/call" {
        match message.pointer("/params/name").and_then(Value::as_str) {
            Some("get_acal_snapshot") => {
                return Some(mcp_result(
                    id,
                    mcp_get_acal_snapshot_call(runtime_client).await,
                ));
            }
            Some("arkhe_submit_work") => {
                let arguments = message
                    .pointer("/params/arguments")
                    .cloned()
                    .unwrap_or(Value::Null);
                let empty_headers = HeaderMap::new();
                let tool_result =
                    match mcp_submit_work_call(&arguments, &empty_headers, runtime_client).await {
                        Ok(payload) => json!({
                            "content": [{ "type": "text", "text": payload.to_string() }],
                            "isError": false
                        }),
                        Err(err) => mcp_tool_error(err.code, err.message),
                    };
                return Some(mcp_result(id, tool_result));
            }
            _ => {}
        }
    }
    handle_mcp_message(message)
}

fn acal_fail_closed_tool_error(configured: bool, error_code: &str, error: String) -> Value {
    json!({
        "content": [{
            "type": "text",
            "text": json!({
                "configured": configured,
                "reachable": false,
                "tau_status": "INCONCLUSIVO",
                "epistemic_state": "INDETERMINADO",
                "error_code": error_code,
                "error": error
            }).to_string()
        }],
        "isError": true
    })
}

async fn mcp_get_acal_snapshot_call(
    runtime_client: Option<&arkhe_runtime_client::ArkheRuntimeClient>,
) -> Value {
    let Some(client) = runtime_client else {
        return acal_fail_closed_tool_error(
            false,
            "ARKHE_RUNTIME_UNCONFIGURED",
            "ARKHE_RUNTIME_URL não configurado; snapshot ACAL indisponível (fail-closed).".into(),
        );
    };
    match client.get_acal_snapshot().await {
        Ok(snapshot) => {
            let tau_status = snapshot
                .last_tau_label
                .clone()
                .or_else(|| {
                    snapshot
                        .last_report
                        .as_ref()
                        .map(|r| r.tau_status.as_str().to_string())
                })
                .unwrap_or_else(|| "NÃO ENCONTRADO".to_string());
            let payload = json!({
                "configured": true,
                "reachable": true,
                "tau_status": tau_status,
                "monitoring_authority": snapshot.monitoring_authority,
                "snapshot": snapshot
            });
            json!({
                "content": [{
                    "type": "text",
                    "text": payload.to_string()
                }],
                "isError": false
            })
        }
        Err(arkhe_runtime_client::RuntimeClientError::InvalidResponse(reason)) => {
            acal_fail_closed_tool_error(
                true,
                "ACAL_SNAPSHOT_INVALID_PAYLOAD",
                format!("payload ACAL inválido do arkhe-runtime: {reason}"),
            )
        }
        Err(err) => acal_fail_closed_tool_error(
            true,
            "ACAL_SNAPSHOT_UNAVAILABLE",
            format!("falha ao consultar GET /v1/acal/snapshot no arkhe-runtime: {err}"),
        ),
    }
}

fn mcp_result(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn mcp_tool_call(message: &Value) -> Value {
    let name = message
        .pointer("/params/name")
        .and_then(Value::as_str)
        .unwrap_or("");
    let arguments = message
        .pointer("/params/arguments")
        .cloned()
        .unwrap_or(Value::Null);
    match name {
        "get_acal_snapshot" => acal_fail_closed_tool_error(
            false,
            "ARKHE_RUNTIME_UNCONFIGURED",
            "get_acal_snapshot requer execução assíncrona com ARKHE_RUNTIME_URL configurado (fail-closed).".into(),
        ),
        "arkhe_submit_work" => mcp_tool_error(
            "UNMEDIATED_CALL_REJECTED",
            "FAIL_CLOSED: arkhe_submit_work requer execução assíncrona mediada pelo ContainmentGate",
        ),
        "verify_artifact" => mcp_verify_artifact_call(&arguments),
        "verify_mmr" => mcp_verify_mmr_call(&arguments),
        "verify_c2pa_claim_signature" => mcp_verify_c2pa_claim_signature_call(&arguments),
        "verify_receipt" => match serde_json::from_value::<VerifyRequest>(arguments) {
            Ok(request) => {
                let verdict = judge(&request);
                json!({
                    "content": [{ "type": "text", "text": serde_json::to_string(&verdict).unwrap_or_else(|_| "{}".into()) }],
                    "isError": false
                })
            }
            Err(error) => json!({
                "content": [{ "type": "text", "text": error.to_string() }],
                "isError": true
            }),
        },
        _ => json!({
            "content": [{ "type": "text", "text": "unknown tool" }],
            "isError": true
        }),
    }
}

pub fn serve_stdio() -> anyhow::Result<()> {
    use std::io::BufReader;
    let mut reader = BufReader::new(std::io::stdin().lock());
    let mut stdout = std::io::stdout().lock();
    loop {
        let Some(message) = read_frame(&mut reader)? else {
            break;
        };
        if let Some(response) = handle_mcp_message(&message) {
            write_frame(&mut stdout, &response)?;
        }
    }
    Ok(())
}

/// Executa o servidor MCP via stdio de forma assíncrona, delegando `get_acal_snapshot`
/// para o `ArkheRuntimeClient` canônico quando configurado.
pub async fn serve_stdio_async(
    runtime_client: Option<arkhe_runtime_client::ArkheRuntimeClient>,
) -> anyhow::Result<()> {
    use std::io::BufReader;
    let mut reader = BufReader::new(std::io::stdin().lock());
    let mut stdout = std::io::stdout().lock();
    loop {
        let Some(message) = read_frame(&mut reader)? else {
            break;
        };
        if let Some(response) = handle_mcp_message_async(&message, runtime_client.as_ref()).await {
            write_frame(&mut stdout, &response)?;
        }
    }
    Ok(())
}

fn read_frame(reader: &mut impl std::io::BufRead) -> anyhow::Result<Option<Value>> {
    use std::io::{BufRead, Read};

    let mut content_length = None;
    let mut header_lines = 0usize;
    loop {
        let mut line = String::new();
        let bytes_read = reader
            .by_ref()
            .take((MAX_MCP_HEADER_LINE_BYTES + 1) as u64)
            .read_line(&mut line)?;
        if bytes_read == 0 {
            if header_lines == 0 {
                return Ok(None);
            }
            anyhow::bail!("FAIL_CLOSED: EOF inesperado ao ler cabeçalhos do frame MCP");
        }
        if bytes_read > MAX_MCP_HEADER_LINE_BYTES {
            anyhow::bail!(
                "FAIL_CLOSED: linha de cabeçalho MCP excede o limite de {MAX_MCP_HEADER_LINE_BYTES} bytes"
            );
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        header_lines += 1;
        if header_lines > MAX_MCP_HEADER_LINES {
            anyhow::bail!(
                "FAIL_CLOSED: frame MCP excede o limite máximo de {MAX_MCP_HEADER_LINES} linhas de cabeçalho"
            );
        }
        if let Some(rest) = trimmed.strip_prefix("Content-Length:") {
            content_length = Some(rest.trim().parse::<usize>()?);
        }
    }
    let length =
        content_length.ok_or_else(|| anyhow::anyhow!("mcp frame is missing Content-Length"))?;
    if length > 1_048_576 {
        anyhow::bail!("mcp frame is larger than 1 MiB");
    }
    let mut buffer = vec![0u8; length];
    reader.read_exact(&mut buffer)?;
    let text = std::str::from_utf8(&buffer)
        .map_err(|err| anyhow::anyhow!("FAIL_CLOSED: frame MCP contém UTF-8 inválido: {err}"))?;
    let value = arkhe_verify_core::parse_json_value_no_duplicate_keys(text.as_bytes())
        .map_err(|err| anyhow::anyhow!("FAIL_CLOSED: frame MCP rejeitado (F0.1): {err}"))?;
    Ok(Some(value))
}

fn write_frame(writer: &mut impl std::io::Write, message: &Value) -> anyhow::Result<()> {
    let bytes = serde_json::to_vec(message)?;
    write!(writer, "Content-Length: {}\r\n\r\n", bytes.len())?;
    writer.write_all(&bytes)?;
    writer.flush()?;
    Ok(())
}

pub fn judge(request: &VerifyRequest) -> Verdict {
    judge_with_rosters(request, None)
}

/// Evaluate a verification request, optionally enforcing multi-tenant trust
/// rosters (P-05). Never infers `tenant` from a seat header.
pub fn judge_with_rosters(request: &VerifyRequest, rosters: Option<&TenantRosters>) -> Verdict {
    judge_with_rosters_localized(request, rosters, arkhe_l10n::Locale::PtBr)
}

fn judge_base_with_rosters_localized<'a>(
    request: &'a VerifyRequest,
    rosters: Option<&TenantRosters>,
    locale: arkhe_l10n::Locale,
) -> (Verdict, Option<(&'a str, SuitePolicy)>) {
    let mut verdict = verify(VerifyInput {
        receipt: &request.receipt,
        trust: &request.trust,
        expect_purpose: request.expect_purpose.as_deref(),
        subject_sha256: request.subject_sha256.as_deref(),
        policy_sha256: request.policy_sha256.as_deref(),
        admission_id: request.admission_id.as_deref(),
        commit_id: request.commit_id.as_deref(),
        artifact_sha256: request.artifact_sha256.as_deref(),
        model_sha256: request.model_sha256.as_deref(),
        data_sha256: request.data_sha256.as_deref(),
        pipeline_sha256: request.pipeline_sha256.as_deref(),
        plan_sha256: request.plan_sha256.as_deref(),
        output_sha256: request.output_sha256.as_deref(),
        action_id: request.action_id.as_deref(),
        invariant: request.invariant.as_ref(),
        expect_invariant: request.expect_invariant.as_deref(),
        expect_invariant_version: request.expect_invariant_version.as_deref(),
        anchor_checkpoint: request.anchor_checkpoint.as_ref(),
        anchor_inclusion: request.anchor_inclusion.as_ref(),
    });

    if let Some(ref wi) = request.workload_identity {
        if let Err(err) = wi.validate() {
            verdict
                .components
                .insert("workload_identity".into(), "FAIL".into());
            verdict.overall = "FAIL".into();
            verdict.notes.push(err.to_string());
            return (verdict, None);
        }
        if let (Some(req_model), Some(wi_model)) =
            (request.model_sha256.as_deref(), wi.model_digest)
        {
            if !req_model.trim().eq_ignore_ascii_case(&wi_model.to_hex()) {
                verdict
                    .components
                    .insert("workload_identity".into(), "FAIL".into());
                verdict.overall = "FAIL".into();
                verdict.notes.push(
                    "FAIL_CLOSED: model_digest de WorkloadIdentity diverge de model_sha256".into(),
                );
                return (verdict, None);
            }
        }
        verdict
            .components
            .insert("workload_identity".into(), "PASS".into());
    } else if rosters.is_some() {
        verdict
            .components
            .insert("workload_identity".into(), "FAIL".into());
        verdict.overall = "FAIL".into();
        verdict.notes.push(
            "FAIL_CLOSED: workload_identity obrigatória quando TenantRosters está configurado"
                .into(),
        );
    }

    // Enforce tenant-roster isolation when multi-tenant rosters or explicit tenant are supplied (P-05).
    let receipt_tenant = request.receipt.body.get("tenant").and_then(Value::as_str);

    if let (Some(req_t), Some(rec_t)) = (request.tenant.as_deref(), receipt_tenant) {
        if req_t != rec_t {
            verdict.components.insert("signer".into(), "FAIL".into());
            verdict.overall = "FAIL".into();
            verdict.notes.push(arkhe_l10n::t_fmt_for(
                locale,
                "verify.note.TENANT_MISMATCH",
                &[("receipt_tenant", rec_t), ("request_tenant", req_t)],
            ));
            return (verdict, None);
        }
    }

    let mut tenant_suite_policy: Option<(&'a str, SuitePolicy)> = None;

    if let Some(tenant_rosters) = rosters {
        let resolved_tenant = request.tenant.as_deref().or(receipt_tenant);
        match resolved_tenant {
            Some(t) if tenant_rosters.contains_trust(t, &request.trust) => {
                tenant_suite_policy = Some((t, tenant_rosters.suite_policy_for(t)));
            }
            Some(t) => {
                verdict.components.insert("signer".into(), "FAIL".into());
                verdict.overall = "FAIL".into();
                verdict.notes.push(arkhe_l10n::t_fmt_for(
                    locale,
                    "verify.note.TRUST_NOT_REGISTERED",
                    &[("tenant", t)],
                ));
                tenant_suite_policy = Some((t, tenant_rosters.suite_policy_for(t)));
            }
            None => {
                verdict.components.insert("signer".into(), "FAIL".into());
                verdict.overall = "FAIL".into();
                verdict
                    .notes
                    .push(arkhe_l10n::t_for(locale, "verify.note.TENANT_REQUIRED").to_string());
            }
        }
    }

    (verdict, tenant_suite_policy)
}

/// Evaluate a verification request with localized multi-tenant notes.
pub fn judge_with_rosters_localized(
    request: &VerifyRequest,
    rosters: Option<&TenantRosters>,
    locale: arkhe_l10n::Locale,
) -> Verdict {
    let (mut verdict, tenant_suite_policy) =
        judge_base_with_rosters_localized(request, rosters, locale);

    if request.receipt_envelope.is_some() || request.receipt_envelope_mmr_proof.is_some() {
        match verify_bound_receipt_envelope(request, rosters) {
            Ok(_) => {
                verdict
                    .components
                    .insert("receipt_envelope".into(), "PASS".into());
            }
            Err(reason) => {
                verdict
                    .components
                    .insert("receipt_envelope".into(), "FAIL".into());
                verdict.overall = "FAIL".into();
                verdict.notes.push(reason);
            }
        }
    } else if let Some((tenant, policy)) = tenant_suite_policy {
        if !policy.allows(SuiteId::Ed25519) {
            verdict
                .components
                .insert("receipt_envelope".into(), "FAIL".into());
            verdict.overall = "FAIL".into();
            verdict.notes.push(arkhe_l10n::t_fmt_for(
                locale,
                "verify.note.PQC_REQUIRED_FOR_TENANT",
                &[("tenant", tenant)],
            ));
        }
    }

    verdict
}

async fn health(State(state): State<AppState>) -> Json<Value> {
    let auth_mode = if state.cloud.oidc.is_some() {
        "oidc-jwt"
    } else if state.cloud.kms_keyring.is_some() {
        "kms-keyring"
    } else if state.caller_auth.is_some() {
        "operator-signed-token"
    } else {
        "absent"
    };
    Json(json!({
        "service": "arkhe-provenance-mcp",
        "verify": "ready",
        "auth": auth_mode,
        "postgres": if state.pool.is_some() { "ready" } else { "absent" },
        "seats": if state.platform.is_some() { "enforced" } else { "absent" },
        "meter": if state.cloud.meter_publisher.is_some() {
            "event-broker"
        } else if state.platform.is_some() {
            "directory"
        } else {
            "absent"
        },
        "tenant_rosters": if state.tenant_rosters.is_some() { "enforced" } else { "absent" },
        "rate_limiter": if state.cloud.rate_limiter.is_some() { "enforced" } else { "absent" },
        "entitlement_cache": if state.cloud.entitlement_cache.is_some() { "active" } else { "absent" }
    }))
}

#[derive(Debug, Clone)]
pub struct AuthenticatedCaller {
    pub seat: String,
    pub tenant: Option<String>,
    pub roles: Vec<String>,
    pub scopes: Vec<String>,
}

impl AuthenticatedCaller {
    /// Returns the authenticated tenant identifier, falling back to `seat` when
    /// the credential does not carry a separate tenant claim.
    pub fn tenant_id(&self) -> String {
        self.tenant.clone().unwrap_or_else(|| self.seat.clone())
    }

    /// Returns `true` when the caller carries an operator-level OIDC role.
    pub fn is_operator(&self) -> bool {
        self.roles
            .iter()
            .any(|r| matches!(r.as_str(), "operator" | "admin" | "owner"))
    }

    /// Returns `true` when the caller is authorized for `required`.
    ///
    /// For credentials carrying explicit `scopes` (API keys and `CallerToken`s),
    /// `required` must be present in `self.scopes`. For OIDC JWTs (`self.scopes`
    /// empty), privileged `keys:manage` and `billing:manage` operations require an
    /// operator role while standard scopes (`verify:read`, `billing:read`) remain
    /// permitted.
    pub fn has_scope(&self, required: &str) -> bool {
        if self.scopes.is_empty() {
            if matches!(required, "keys:manage" | "billing:manage") {
                self.is_operator()
            } else {
                true
            }
        } else {
            self.scopes.iter().any(|s| s == required)
        }
    }

    /// Returns the first scope in `requested` that is not permitted by `self.scopes`,
    /// enforcing `requested_scopes ⊆ caller.scopes` for scoped credentials while
    /// preserving empty-scope OIDC handling.
    pub fn first_disallowed_scope<'a>(&self, requested: &'a [String]) -> Option<&'a str> {
        if self.scopes.is_empty() {
            return None;
        }
        requested
            .iter()
            .map(String::as_str)
            .find(|req| !self.scopes.iter().any(|held| held == req))
    }

    /// Returns `true` when the caller may delegate every scope in `requested`.
    ///
    /// When `self.scopes` is non-empty, every requested scope must already be
    /// present in `self.scopes` to prevent vertical privilege escalation.
    #[allow(dead_code)]
    pub(crate) fn allows_scopes(&self, requested: &[String]) -> bool {
        self.first_disallowed_scope(requested).is_none()
    }
}

/// Marker trait encoding the required caller scope in Axum handler signatures.
pub trait RequiredScope: Send + Sync + 'static {
    /// Required scope string, or `None` when any authenticated caller is accepted.
    const SCOPE: Option<&'static str>;
}

/// Marker type requiring the `verify:read` scope.
#[derive(Debug, Clone, Copy)]
pub struct VerifyRead;

impl RequiredScope for VerifyRead {
    const SCOPE: Option<&'static str> = Some("verify:read");
}

/// Marker type requiring the `billing:read` scope.
#[derive(Debug, Clone, Copy)]
pub struct BillingRead;

impl RequiredScope for BillingRead {
    const SCOPE: Option<&'static str> = Some("billing:read");
}

/// Marker type requiring the `billing:manage` scope.
#[derive(Debug, Clone, Copy)]
pub struct BillingManage;

impl RequiredScope for BillingManage {
    const SCOPE: Option<&'static str> = Some("billing:manage");
}

/// Marker type requiring the `keys:manage` scope.
#[derive(Debug, Clone, Copy)]
pub struct KeysManage;

impl RequiredScope for KeysManage {
    const SCOPE: Option<&'static str> = Some("keys:manage");
}

/// Marker type requiring an authenticated caller without a specific scope check.
#[derive(Debug, Clone, Copy)]
pub struct AuthenticatedAny;

impl RequiredScope for AuthenticatedAny {
    const SCOPE: Option<&'static str> = None;
}

/// Builds a localized HTTP 403 `INSUFFICIENT_SCOPE` error response with `traceparent`.
pub(crate) fn insufficient_scope_error(
    locale: arkhe_l10n::Locale,
    required_scope: &str,
    traceparent: &str,
) -> http_error::HttpApiError {
    let msg = match locale {
        arkhe_l10n::Locale::EnUs => {
            format!("Caller token is missing required scope '{required_scope}'.")
        }
        arkhe_l10n::Locale::PtBr | arkhe_l10n::Locale::PtPt => {
            format!("O token do chamador não possui o escopo obrigatório '{required_scope}'.")
        }
    };
    http_error::HttpApiError::with_message(StatusCode::FORBIDDEN, locale, "INSUFFICIENT_SCOPE", msg)
        .with_header("traceparent", traceparent)
}

/// Builds a localized HTTP 403 `INSUFFICIENT_SCOPE` error response with `traceparent`
/// when a route requires an interactive operator OIDC session.
pub(crate) fn operator_oidc_required_error(
    locale: arkhe_l10n::Locale,
    traceparent: &str,
) -> http_error::HttpApiError {
    let msg = match locale {
        arkhe_l10n::Locale::EnUs => "This operation requires an interactive operator OIDC session.",
        arkhe_l10n::Locale::PtBr | arkhe_l10n::Locale::PtPt => {
            "Esta operação requer uma sessão OIDC interativa de operador."
        }
    };
    http_error::HttpApiError::with_message(StatusCode::FORBIDDEN, locale, "INSUFFICIENT_SCOPE", msg)
        .with_header("traceparent", traceparent)
}

/// Typed Axum extractor that authenticates the caller and requires an
/// interactive OIDC JWT (`caller.scopes.is_empty()`) carrying an operator-level
/// role (`operator`, `admin`, or `owner`) before handler business logic executes.
#[derive(Debug, Clone)]
pub struct OperatorOnly {
    pub caller: AuthenticatedCaller,
}

impl OperatorOnly {
    pub fn tenant_id(&self) -> String {
        self.caller.tenant_id()
    }

    pub fn is_operator(&self) -> bool {
        self.caller.is_operator()
    }
}

impl axum::extract::FromRequestParts<AppState> for OperatorOnly {
    type Rejection = http_error::HttpApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let locale = http_error::resolve_locale(&parts.headers);
        let traceparent = arkhe_telemetry::current_traceparent()
            .unwrap_or_else(|| cloud::resolve_traceparent(&parts.headers));

        let caller = match authenticate_request(state, &parts.headers).await {
            Ok(Some(caller)) => caller,
            Ok(None) => {
                state
                    .cloud
                    .metrics
                    .auth_rejected_missing
                    .fetch_add(1, Ordering::Relaxed);
                return Err(http_error::HttpApiError::new(
                    StatusCode::UNAUTHORIZED,
                    locale,
                    "AUTH_REQUIRED",
                    "verify.error.AUTH_REQUIRED",
                )
                .with_header("traceparent", &traceparent));
            }
            Err(err) => return Err(err.with_header("traceparent", &traceparent)),
        };

        if !caller.scopes.is_empty() || !caller.is_operator() {
            return Err(operator_oidc_required_error(locale, &traceparent));
        }

        Ok(Self { caller })
    }
}

/// Typed Axum extractor that authenticates the caller and enforces `S::SCOPE`
/// before handler business logic executes.
#[derive(Debug, Clone)]
pub struct ScopedCaller<S: RequiredScope> {
    pub caller: AuthenticatedCaller,
    _scope: std::marker::PhantomData<S>,
}

impl<S: RequiredScope> ScopedCaller<S> {
    pub fn tenant_id(&self) -> String {
        self.caller.tenant_id()
    }

    pub fn is_operator(&self) -> bool {
        self.caller.is_operator()
    }

    pub fn first_disallowed_scope<'a>(&self, requested: &'a [String]) -> Option<&'a str> {
        self.caller.first_disallowed_scope(requested)
    }
}

impl<S: RequiredScope> axum::extract::FromRequestParts<AppState> for ScopedCaller<S> {
    type Rejection = http_error::HttpApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let locale = http_error::resolve_locale(&parts.headers);
        let traceparent = arkhe_telemetry::current_traceparent()
            .unwrap_or_else(|| cloud::resolve_traceparent(&parts.headers));

        let caller = match authenticate_request(state, &parts.headers).await {
            Ok(Some(caller)) => caller,
            Ok(None) => {
                state
                    .cloud
                    .metrics
                    .auth_rejected_missing
                    .fetch_add(1, Ordering::Relaxed);
                return Err(http_error::HttpApiError::new(
                    StatusCode::UNAUTHORIZED,
                    locale,
                    "AUTH_REQUIRED",
                    "verify.error.AUTH_REQUIRED",
                )
                .with_header("traceparent", &traceparent));
            }
            Err(err) => return Err(err.with_header("traceparent", &traceparent)),
        };

        if let Some(required) = S::SCOPE {
            if !caller.has_scope(required) {
                return Err(insufficient_scope_error(locale, required, &traceparent));
            }
        }

        Ok(Self {
            caller,
            _scope: std::marker::PhantomData,
        })
    }
}

/// Typed Axum extractor for routes where authentication is optional when no
/// authentication provider is configured, while enforcing `S::SCOPE` whenever
/// authentication is enabled.
#[derive(Debug, Clone)]
pub struct OptionalScopedCaller<S: RequiredScope>(pub Option<ScopedCaller<S>>);

impl<S: RequiredScope> axum::extract::FromRequestParts<AppState> for OptionalScopedCaller<S> {
    type Rejection = http_error::HttpApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let locale = http_error::resolve_locale(&parts.headers);
        let traceparent = arkhe_telemetry::current_traceparent()
            .unwrap_or_else(|| cloud::resolve_traceparent(&parts.headers));

        let Some(caller) = authenticate_request(state, &parts.headers)
            .await
            .map_err(|err| err.with_header("traceparent", &traceparent))?
        else {
            return Ok(Self(None));
        };

        if let Some(required) = S::SCOPE {
            if !caller.has_scope(required) {
                return Err(insufficient_scope_error(locale, required, &traceparent));
            }
        }

        Ok(Self(Some(ScopedCaller {
            caller,
            _scope: std::marker::PhantomData,
        })))
    }
}

#[allow(clippy::result_large_err)]
pub(crate) async fn authenticate_request(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Option<AuthenticatedCaller>, http_error::HttpApiError> {
    let locale = http_error::resolve_locale(headers);
    let auth_enabled = state.cloud.oidc.is_some()
        || state.cloud.kms_keyring.is_some()
        || state.caller_auth.is_some()
        || state.cloud.api_keys.has_any_keys();
    if !auth_enabled {
        return Ok(None);
    }
    let Some(auth_header) = header_text(headers, "authorization") else {
        state
            .cloud
            .metrics
            .auth_rejected_missing
            .fetch_add(1, Ordering::Relaxed);
        return Err(http_error::HttpApiError::new(
            StatusCode::UNAUTHORIZED,
            locale,
            "AUTH_REQUIRED",
            "verify.error.AUTH_REQUIRED",
        ));
    };
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    // 0. Opaque tenant-scoped API key (`Bearer ark_live_...` or `Bearer ark_test_...`).
    if let Some(raw) = auth_header.strip_prefix("Bearer ").map(str::trim) {
        if raw.starts_with("ark_") {
            let tenant_hint = header_text(headers, "x-arkhe-tenant");
            let now_dt = chrono::Utc::now();
            match state
                .cloud
                .api_keys
                .verify_secret(state.pool.as_ref(), tenant_hint.as_deref(), raw, now_dt)
                .await
            {
                Ok(verified) => {
                    return Ok(Some(AuthenticatedCaller {
                        seat: verified.seat,
                        tenant: Some(verified.tenant_id),
                        roles: Vec::new(),
                        scopes: verified.scopes,
                    }));
                }
                Err(api_keys::VerifyKeyError::Revoked) => {
                    state
                        .cloud
                        .metrics
                        .auth_rejected_revoked
                        .fetch_add(1, Ordering::Relaxed);
                    // Uniform HTTP 401 response for unknown, expired, or revoked keys.
                    return Err(http_error::HttpApiError::new(
                        StatusCode::UNAUTHORIZED,
                        locale,
                        "CALLER_CREDENTIAL_INVALID",
                        "verify.error.CALLER_CREDENTIAL_INVALID",
                    ));
                }
                Err(api_keys::VerifyKeyError::Invalid | api_keys::VerifyKeyError::Expired) => {
                    state
                        .cloud
                        .metrics
                        .auth_rejected_invalid
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(http_error::HttpApiError::new(
                        StatusCode::UNAUTHORIZED,
                        locale,
                        "CALLER_CREDENTIAL_INVALID",
                        "verify.error.CALLER_CREDENTIAL_INVALID",
                    ));
                }
            }
        }
    }

    // 1. Try OIDC EdDSA JWT if configured and bearer looks like a 3-segment JWT.
    if let Some(oidc_cfg) = &state.cloud.oidc {
        if let Some(raw) = auth_header.strip_prefix("Bearer ").map(str::trim) {
            if raw.split('.').count() == 3 {
                let claims =
                    arkhe_platform::verify_oidc_jwt(raw, oidc_cfg, now_unix).map_err(|_| {
                        state
                            .cloud
                            .metrics
                            .auth_rejected_invalid
                            .fetch_add(1, Ordering::Relaxed);
                        http_error::HttpApiError::new(
                            StatusCode::UNAUTHORIZED,
                            locale,
                            "OIDC_JWT_FAILED",
                            "verify.error.OIDC_JWT_FAILED",
                        )
                    })?;
                if state
                    .cloud
                    .revocations
                    .as_ref()
                    .is_some_and(|r| r.is_revoked_for_tenant(&claims.tenant, &claims.jti, now_unix))
                {
                    state
                        .cloud
                        .metrics
                        .auth_rejected_revoked
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(http_error::HttpApiError::new(
                        StatusCode::UNAUTHORIZED,
                        locale,
                        "TOKEN_REVOKED",
                        "verify.error.TOKEN_REVOKED",
                    ));
                }
                return Ok(Some(AuthenticatedCaller {
                    seat: claims.seat,
                    tenant: Some(claims.tenant),
                    roles: claims.roles,
                    scopes: Vec::new(),
                }));
            }
        }
    }

    // 2. Operator-signed CallerToken verified via KMS KeyRing or legacy CallerAuthKey.
    if state.cloud.kms_keyring.is_none() && state.caller_auth.is_none() {
        state
            .cloud
            .metrics
            .auth_rejected_invalid
            .fetch_add(1, Ordering::Relaxed);
        return Err(http_error::HttpApiError::new(
            StatusCode::UNAUTHORIZED,
            locale,
            "INVALID_CREDENTIAL_FORMAT",
            "verify.error.INVALID_CREDENTIAL_FORMAT",
        ));
    }
    let token = arkhe_platform::parse_bearer_caller_token(&auth_header).map_err(|_| {
        state
            .cloud
            .metrics
            .auth_rejected_invalid
            .fetch_add(1, Ordering::Relaxed);
        http_error::HttpApiError::new(
            StatusCode::UNAUTHORIZED,
            locale,
            "INVALID_CREDENTIAL_FORMAT",
            "verify.error.INVALID_CREDENTIAL_FORMAT",
        )
    })?;
    if state
        .cloud
        .revocations
        .as_ref()
        .is_some_and(|r| r.is_revoked_for_tenant(&token.seat, &token.nonce, now_unix))
    {
        state
            .cloud
            .metrics
            .auth_rejected_revoked
            .fetch_add(1, Ordering::Relaxed);
        return Err(http_error::HttpApiError::new(
            StatusCode::UNAUTHORIZED,
            locale,
            "TOKEN_REVOKED",
            "verify.error.TOKEN_REVOKED",
        ));
    }
    let verified = if let Some(ring) = &state.cloud.kms_keyring {
        ring.verify_caller_token(&token, now_unix).is_ok()
    } else if let Some(auth_key) = &state.caller_auth {
        arkhe_platform::verify_caller_token(&token, auth_key, now_unix).is_ok()
    } else {
        false
    };
    if !verified {
        state
            .cloud
            .metrics
            .auth_rejected_invalid
            .fetch_add(1, Ordering::Relaxed);
        return Err(http_error::HttpApiError::new(
            StatusCode::UNAUTHORIZED,
            locale,
            "CREDENTIAL_VERIFICATION_FAILED",
            "verify.error.CREDENTIAL_VERIFICATION_FAILED",
        ));
    }
    Ok(Some(AuthenticatedCaller {
        seat: token.seat,
        tenant: None,
        roles: Vec::new(),
        scopes: token.scopes,
    }))
}

async fn verify_http(
    State(state): State<AppState>,
    OptionalScopedCaller(scoped_caller): OptionalScopedCaller<VerifyRead>,
    headers: HeaderMap,
    StrictJson(request): StrictJson<VerifyRequest>,
) -> axum::response::Response {
    use axum::response::IntoResponse;

    let started = Instant::now();
    let locale = http_error::resolve_locale(&headers);
    let traceparent = arkhe_telemetry::current_traceparent();
    let caller = scoped_caller.map(|sc| sc.caller);

    // Enforce per-tenant token-bucket rate limiting BEFORE verdict or metering.
    let mut rate_limit_remaining: Option<u64> = None;
    if let Some(limiter) = &state.cloud.rate_limiter {
        let bucket_key = caller
            .as_ref()
            .and_then(|c| c.tenant.clone())
            .or_else(|| request.tenant.clone())
            .or_else(|| caller.as_ref().map(|c| c.seat.clone()))
            .or_else(|| header_text(&headers, "x-arkhe-seat"))
            .unwrap_or_else(|| "default".to_string());
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let decision = limiter.check_at(&bucket_key, now_ms);
        if !decision.allowed {
            state
                .cloud
                .metrics
                .rate_limit_rejected
                .fetch_add(1, Ordering::Relaxed);
            let mut err = http_error::HttpApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                locale,
                "RATE_LIMIT_EXCEEDED",
                "verify.error.RATE_LIMIT_EXCEEDED",
            )
            .with_field("retry_after_seconds", json!(decision.retry_after_seconds))
            .with_header("retry-after", &decision.retry_after_seconds.to_string())
            .with_header("x-ratelimit-remaining", "0");
            if let Some(tp) = traceparent.as_deref() {
                err = err.with_header("traceparent", tp);
            }
            return err.into_response();
        }
        rate_limit_remaining = Some(decision.remaining);
    }

    // OIDC tenant binding: if token carries a tenant claim, request tenant cannot spoof another tenant.
    if let (Some(token_tenant), Some(req_tenant)) = (
        caller.as_ref().and_then(|c| c.tenant.as_deref()),
        request.tenant.as_deref(),
    ) {
        if token_tenant != req_tenant {
            state
                .cloud
                .metrics
                .auth_rejected_cross_seat
                .fetch_add(1, Ordering::Relaxed);
            let mut err = http_error::HttpApiError::new(
                StatusCode::FORBIDDEN,
                locale,
                "TENANT_MISMATCH",
                "verify.error.TENANT_MISMATCH",
            );
            if let Some(tp) = traceparent.as_deref() {
                err = err.with_header("traceparent", tp);
            }
            return err.into_response();
        }
    }

    let authenticated_seat = caller.as_ref().map(|c| c.seat.clone());
    let effective_tenant = caller
        .as_ref()
        .and_then(|c| c.tenant.clone())
        .or_else(|| request.tenant.clone())
        .or_else(|| authenticated_seat.clone())
        .or_else(|| header_text(&headers, "x-arkhe-seat"));

    // Local in-process entitlement check (zero PostgreSQL queries on the hot path).
    if let (Some(cache), Some(tenant_id)) = (&state.cloud.entitlement_cache, &effective_tenant) {
        if let arkhe_platform::EntitlementDecision::Denied { status } = cache.check(tenant_id) {
            state
                .cloud
                .metrics
                .entitlement_rejected
                .fetch_add(1, Ordering::Relaxed);
            let mut resp = (
                StatusCode::PAYMENT_REQUIRED,
                Json(json!({
                    "code": "SUBSCRIPTION_INACTIVE",
                    "error": format!("assinatura de faturamento inativa para o tenant '{tenant_id}' (status: {status})"),
                    "tenant_id": tenant_id,
                    "billing_status": status,
                })),
            )
                .into_response();
            http_error::apply_language_headers(resp.headers_mut(), locale);
            if let Some(tp) = traceparent.as_deref() {
                if let Ok(hv) = HeaderValue::from_str(tp) {
                    resp.headers_mut().insert("traceparent", hv);
                }
            }
            return resp;
        }
    }

    if let Some(platform) = &state.platform {
        let seat = header_text(&headers, "x-arkhe-seat");
        if seat.is_none() || header_text(&headers, "idempotency-key").is_none() {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "assento (X-Arkhe-Seat) e chave de idempotência são obrigatórios"})),
            )
                .into_response();
        }
        let seat = seat.unwrap();
        // P-03: Credential issued for seat A cannot meter against seat B.
        if let Some(token_seat) = &authenticated_seat {
            if token_seat != &seat {
                state
                    .cloud
                    .metrics
                    .auth_rejected_cross_seat
                    .fetch_add(1, Ordering::Relaxed);
                let mut err = http_error::HttpApiError::new(
                    StatusCode::FORBIDDEN,
                    locale,
                    "SEAT_MISMATCH",
                    "verify.error.SEAT_MISMATCH",
                );
                if let Some(tp) = traceparent.as_deref() {
                    err = err.with_header("traceparent", tp);
                }
                return err.into_response();
            }
        }
        if arkhe_platform::require_active(&platform.seats, &seat).is_err() {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error": "o assento não está ativo"})),
            )
                .into_response();
        }
    }

    // Commercial cloud mode: enforce tenant_billing_accounts.status before verification/metering.
    // Offline and on-premise deployments without Stripe configuration bypass this completely.
    let commercial_billing_active = state.cloud.stripe_checkout.is_some()
        || state.cloud.stripe_billing.is_some()
        || state.cloud.enforce_billing_status;
    if commercial_billing_active && state.cloud.entitlement_cache.is_none() {
        let billing_tenant_id = caller
            .as_ref()
            .and_then(|c| c.tenant.clone())
            .or_else(|| request.tenant.clone())
            .or_else(|| authenticated_seat.clone())
            .or_else(|| header_text(&headers, "x-arkhe-seat"));
        if let Some(tid) = billing_tenant_id {
            let account = if let Some(pool) = &state.pool {
                match billing_api::pg_get_billing_account(pool, &tid).await {
                    Ok(acc) => acc,
                    Err(err) => {
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(json!({
                                "error": format!("billing account lookup failed: {err}")
                            })),
                        )
                            .into_response();
                    }
                }
            } else if let Some(ledger) = &state.cloud.billing_ledger {
                match ledger.get_account(&tid) {
                    Ok(acc) => acc,
                    Err(err) => {
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(json!({
                                "code": "BILLING_LEDGER_UNAVAILABLE",
                                "error": format!("billing ledger unavailable: {err}")
                            })),
                        )
                            .into_response();
                    }
                }
            } else {
                None
            };
            match account {
                Some(acc) if matches!(acc.status.as_str(), "active" | "trialing") => {}
                Some(acc) => {
                    state
                        .cloud
                        .metrics
                        .billing_rejected_inactive
                        .fetch_add(1, Ordering::Relaxed);
                    return (
                        StatusCode::PAYMENT_REQUIRED,
                        Json(json!({
                            "code": "BILLING_ACCOUNT_INACTIVE",
                            "error": format!("tenant billing account is '{}'; active subscription required", acc.status),
                            "tenant_id": acc.tenant_id,
                            "status": acc.status,
                            "portal_endpoint": "/v1/billing/portal-sessions",
                            "checkout_endpoint": "/v1/billing/checkout-sessions",
                        })),
                    )
                        .into_response();
                }
                None if state.cloud.stripe_checkout.is_some()
                    || state.cloud.enforce_billing_status =>
                {
                    state
                        .cloud
                        .metrics
                        .billing_rejected_inactive
                        .fetch_add(1, Ordering::Relaxed);
                    return (
                        StatusCode::PAYMENT_REQUIRED,
                        Json(json!({
                            "code": "BILLING_ACCOUNT_REQUIRED",
                            "error": "no active billing account found for tenant; complete checkout at POST /v1/billing/checkout-sessions",
                            "tenant_id": tid,
                            "portal_endpoint": "/v1/billing/portal-sessions",
                            "checkout_endpoint": "/v1/billing/checkout-sessions",
                        })),
                    )
                        .into_response();
                }
                None => {}
            }
        }
    }
    let (mut verdict, wormgraph_recorded) = judge_and_record_with_rosters_localized(
        &request,
        state.tenant_rosters.as_ref(),
        locale,
        &state.wormgraph,
    )
    .await;
    let receipt_bytes = serde_json::to_vec(&request.receipt).unwrap_or_default();
    let digest = hex::encode(Sha256::digest(&receipt_bytes));
    verdict.persistence = match &state.pool {
        None => {
            if wormgraph_recorded {
                "WORMGRAPH_RECORDED".to_string()
            } else {
                "NOT_PERFORMED".to_string()
            }
        }
        Some(pool) => match record(pool, &verdict, &digest).await {
            Ok(()) => {
                state
                    .cloud
                    .metrics
                    .pg_obs_recorded
                    .fetch_add(1, Ordering::Relaxed);
                "RECORDED".to_string()
            }
            Err(_) => {
                state
                    .cloud
                    .metrics
                    .pg_obs_unavailable
                    .fetch_add(1, Ordering::Relaxed);
                "UNAVAILABLE".to_string()
            }
        },
    };
    if let Some(publisher) = &state.cloud.meter_publisher {
        let seat = header_text(&headers, "x-arkhe-seat")
            .or_else(|| authenticated_seat.clone())
            .unwrap_or_else(|| "default".to_string());
        let tenant_id = effective_tenant.clone().unwrap_or_else(|| seat.clone());
        let idempotency_key = header_text(&headers, "idempotency-key").unwrap_or_else(|| {
            format!(
                "auto:{}:{}",
                verdict.receipt_id,
                traceparent.as_deref().unwrap_or("none")
            )
        });
        let ev = arkhe_platform::MeterUsageEvent::new_now(
            tenant_id,
            seat,
            idempotency_key,
            verdict.receipt_id.clone(),
            verdict.overall.clone(),
        );
        match publisher.publish(&ev).await {
            Ok(arkhe_platform::PublishOutcome::Published) => {
                state
                    .cloud
                    .metrics
                    .meter_published
                    .fetch_add(1, Ordering::Relaxed);
                state
                    .cloud
                    .metrics
                    .meter_appended
                    .fetch_add(1, Ordering::Relaxed);
            }
            Ok(arkhe_platform::PublishOutcome::Spilled { pending_count }) => {
                state
                    .cloud
                    .metrics
                    .meter_spilled
                    .fetch_add(1, Ordering::Relaxed);
                state
                    .cloud
                    .metrics
                    .meter_appended
                    .fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    pending_count,
                    "event broker unreachable; spilled meter event to bounded local buffer"
                );
            }
            Err(err) => {
                state
                    .cloud
                    .metrics
                    .meter_publish_errors
                    .fetch_add(1, Ordering::Relaxed);
                tracing::error!(
                    error = %err,
                    "durable meter event publish failed; failing closed to prevent unbilled verification"
                );
                let mut resp = (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({
                        "code": "BILLING_BROKER_UNAVAILABLE",
                        "error": format!("broker de eventos de medição indisponível: {err}")
                    })),
                )
                    .into_response();
                http_error::apply_language_headers(resp.headers_mut(), locale);
                if let Some(tp) = traceparent.as_deref() {
                    if let Ok(hv) = HeaderValue::from_str(tp) {
                        resp.headers_mut().insert("traceparent", hv);
                    }
                }
                return resp;
            }
        }
    } else if state.cloud.billing_ledger.is_some()
        || (state.pool.is_some() && commercial_billing_active)
    {
        let seat = header_text(&headers, "x-arkhe-seat")
            .or_else(|| authenticated_seat.clone())
            .unwrap_or_else(|| "default".to_string());
        let tenant_id = caller
            .as_ref()
            .and_then(|c| c.tenant.clone())
            .or_else(|| request.tenant.clone())
            .unwrap_or_else(|| seat.clone());
        if let Some(key) = header_text(&headers, "idempotency-key") {
            let ev = arkhe_platform::LedgerMeterEvent::new_now(
                tenant_id,
                seat,
                key,
                verdict.receipt_id.clone(),
                verdict.overall.clone(),
            );
            let outcome = if let Some(pool) = &state.pool {
                let pg_res = billing_api::pg_record_meter_event(pool, &ev).await;
                if let (Ok(_), Some(ledger)) = (&pg_res, &state.cloud.billing_ledger) {
                    let _ = ledger.record_event(ev);
                }
                pg_res
            } else if let Some(ledger) = &state.cloud.billing_ledger {
                ledger.record_event(ev)
            } else {
                Ok(arkhe_platform::MeterOutcome::Appended)
            };
            match outcome {
                Ok(arkhe_platform::MeterOutcome::Appended) => {
                    state
                        .cloud
                        .metrics
                        .meter_appended
                        .fetch_add(1, Ordering::Relaxed);
                }
                Ok(arkhe_platform::MeterOutcome::Replay) => {
                    state
                        .cloud
                        .metrics
                        .meter_replayed
                        .fetch_add(1, Ordering::Relaxed);
                }
                Err(error) => {
                    let raw = error.to_string();
                    if raw.contains("poisoned") {
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(json!({
                                "code": "BILLING_LEDGER_UNAVAILABLE",
                                "error": format!("falha ao registrar medição no ledger de faturamento: {raw}")
                            })),
                        )
                            .into_response();
                    }
                    state
                        .cloud
                        .metrics
                        .meter_conflict
                        .fetch_add(1, Ordering::Relaxed);
                    let status = if raw.contains("another receipt") {
                        StatusCode::CONFLICT
                    } else {
                        StatusCode::BAD_REQUEST
                    };
                    return (
                        status,
                        Json(json!({
                            "error": format!("falha ao registrar medição no ledger de faturamento: {raw}")
                        })),
                    )
                        .into_response();
                }
            }
        }
    }
    if let Some(platform) = &state.platform {
        let seat = header_text(&headers, "x-arkhe-seat").unwrap();
        let key = header_text(&headers, "idempotency-key").unwrap();
        let event = arkhe_platform::MeterEvent {
            schema: "arkhe-meter/v1".into(),
            idempotency_key: key,
            seat,
            receipt_id: verdict.receipt_id.clone(),
            overall: verdict.overall.clone(),
            units: 1,
        };
        match arkhe_platform::record(&platform.meter_dir, &event) {
            Ok(arkhe_platform::MeterOutcome::Appended) => {
                state
                    .cloud
                    .metrics
                    .meter_appended
                    .fetch_add(1, Ordering::Relaxed);
            }
            Ok(arkhe_platform::MeterOutcome::Replay) => {
                state
                    .cloud
                    .metrics
                    .meter_replayed
                    .fetch_add(1, Ordering::Relaxed);
            }
            Err(error) => {
                let raw = error.to_string();
                if raw.contains("poisoned") {
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(json!({
                            "code": "METER_INDEX_UNAVAILABLE",
                            "error": format!("falha ao registrar evento de medição: {raw}")
                        })),
                    )
                        .into_response();
                }
                state
                    .cloud
                    .metrics
                    .meter_conflict
                    .fetch_add(1, Ordering::Relaxed);
                let status = if raw.contains("another receipt") {
                    StatusCode::CONFLICT
                } else {
                    StatusCode::BAD_REQUEST
                };
                return (
                    status,
                    Json(json!({
                        "error": format!("falha ao registrar evento de medição: {raw}")
                    })),
                )
                    .into_response();
            }
        }
    }
    let elapsed_us = started.elapsed().as_micros() as u64;
    state
        .cloud
        .metrics
        .record_verify(&verdict.overall, elapsed_us);
    tracing::info!(
        receipt_id = %verdict.receipt_id,
        overall = %verdict.overall,
        elapsed_us,
        "verified receipt"
    );
    let mut resp = Json(verdict).into_response();
    http_error::apply_language_headers(resp.headers_mut(), locale);
    if let Some(tp) = traceparent.as_deref() {
        if let Ok(hv) = HeaderValue::from_str(tp) {
            resp.headers_mut().insert("traceparent", hv);
        }
    }
    if let Some(rem) = rate_limit_remaining {
        if let Ok(hv) = HeaderValue::from_str(&rem.to_string()) {
            resp.headers_mut().insert("x-ratelimit-remaining", hv);
        }
    }
    resp
}

fn header_text(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.to_string())
}

async fn record(pool: &PgPool, verdict: &Verdict, digest: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO provenance_observations (receipt_id, receipt_kind, overall, receipt_sha256) VALUES ($1, $2, $3, $4)",
    )
    .bind(&verdict.receipt_id)
    .bind(&verdict.kind)
    .bind(&verdict.overall)
    .bind(digest)
    .execute(pool)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_flow::{emit_gate0, policy_bytes, sha256_hex, GATE0_PURPOSE, GATE0_SUBJECT};
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn endpoint_logic_does_not_read_a_database() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("arkhe-mcp-{stamp}"));
        emit_gate0(&dir).unwrap();
        let request = VerifyRequest {
            receipt: arkhe_flow::read_json(&dir.join("admission.json")).unwrap(),
            trust: arkhe_flow::read_json(&dir.join("trust.json")).unwrap(),
            expect_purpose: Some(GATE0_PURPOSE.to_string()),
            tenant: None,
            subject_sha256: Some(sha256_hex(GATE0_SUBJECT)),
            policy_sha256: Some(sha256_hex(&policy_bytes())),
            admission_id: None,
            commit_id: None,
            artifact_sha256: None,
            model_sha256: None,
            data_sha256: None,
            pipeline_sha256: None,
            plan_sha256: None,
            output_sha256: None,
            action_id: None,
            invariant: None,
            expect_invariant: None,
            expect_invariant_version: None,
            anchor_checkpoint: None,
            anchor_inclusion: None,
            receipt_envelope: None,
            receipt_envelope_mmr_proof: None,
            workload_identity: None,
        };
        let verdict = judge(&request);
        assert_eq!(verdict.overall, "PASS");
        assert_eq!(verdict.persistence, "NOT_PERFORMED");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn workload_identity_binds_wormgraph_and_rejects_invalid_fail_closed() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("arkhe-mcp-wi-{stamp}"));
        emit_gate0(&dir).unwrap();
        let receipt: Receipt = arkhe_flow::read_json(&dir.join("admission.json")).unwrap();
        let trust: Trust = arkhe_flow::read_json(&dir.join("trust.json")).unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        let valid_wi = WorkloadIdentity::new(
            "spiffe://arkhe.local/ns/mcp/sa/verifier",
            Digest32::blake3(b"MCP:BIN", b"verifier-v1"),
            None,
            arkhe_core::WorkloadAttestationKind::AfirMlDsa65,
            Digest32::blake3(b"MCP:QUOTE", b"afir-quote-v1"),
        )
        .expect("valid workload identity");

        let make_req = |wi: Option<WorkloadIdentity>| VerifyRequest {
            receipt: receipt.clone(),
            trust: trust.clone(),
            expect_purpose: Some(GATE0_PURPOSE.to_string()),
            tenant: None,
            subject_sha256: Some(sha256_hex(GATE0_SUBJECT)),
            policy_sha256: Some(sha256_hex(&policy_bytes())),
            admission_id: None,
            commit_id: None,
            artifact_sha256: None,
            model_sha256: None,
            data_sha256: None,
            pipeline_sha256: None,
            plan_sha256: None,
            output_sha256: None,
            action_id: None,
            invariant: None,
            expect_invariant: None,
            expect_invariant_version: None,
            anchor_checkpoint: None,
            anchor_inclusion: None,
            receipt_envelope: None,
            receipt_envelope_mmr_proof: None,
            workload_identity: wi,
        };

        let wormgraph = WormGraph::new();
        let invalid_wi = WorkloadIdentity {
            workload_id: String::new(),
            binary_digest: Digest32::blake3(b"MCP:BIN", b"verifier-v1"),
            model_digest: None,
            attestation_kind: arkhe_core::WorkloadAttestationKind::Tee,
            attestation_quote_digest: Digest32::ZERO,
        };
        let (bad_verdict, bad_recorded) = judge_and_record_with_rosters_localized(
            &make_req(Some(invalid_wi)),
            None,
            arkhe_l10n::Locale::PtBr,
            &wormgraph,
        )
        .await;
        assert_eq!(bad_verdict.overall, "FAIL");
        assert_eq!(bad_verdict.components["workload_identity"], "FAIL");
        assert!(!bad_recorded);
        assert_eq!(wormgraph.mmr_len().await, 0);

        let (ok_verdict, ok_recorded) = judge_and_record_with_rosters_localized(
            &make_req(Some(valid_wi)),
            None,
            arkhe_l10n::Locale::PtBr,
            &wormgraph,
        )
        .await;
        assert_eq!(ok_verdict.overall, "PASS");
        assert_eq!(ok_verdict.components["workload_identity"], "PASS");
        assert!(ok_recorded);
        assert_eq!(wormgraph.mmr_len().await, 1);
    }

    /// The discharge over the same entry point the HTTP route and the MCP tool
    /// use. The action alone is inconclusive; named, with its verdict beside
    /// it, it passes. No database is involved in either.
    #[test]
    fn judge_discharges_the_axiom_only_with_a_named_verdict() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("arkhe-mcp-agent-{stamp}"));
        emit_gate0(&dir).unwrap();
        let trust: arkhe_flow::Trust = arkhe_flow::read_json(&dir.join("trust.json")).unwrap();
        let action: Receipt = arkhe_flow::read_json(&dir.join("action.json")).unwrap();
        let signed_verdict: Receipt = arkhe_flow::read_json(&dir.join("verdict.json")).unwrap();
        let artifact = sha256_hex(&std::fs::read(dir.join("artifact.bin")).unwrap());
        let plan = sha256_hex(&std::fs::read(dir.join("plan.json")).unwrap());
        let model = sha256_hex(&std::fs::read(dir.join("model.json")).unwrap());
        let _ = std::fs::remove_dir_all(&dir);

        let request = |invariant: Option<Receipt>, expect: Option<&str>| VerifyRequest {
            receipt: action.clone(),
            trust: trust.clone(),
            expect_purpose: Some(GATE0_PURPOSE.to_string()),
            tenant: None,
            subject_sha256: None,
            policy_sha256: None,
            admission_id: None,
            commit_id: None,
            artifact_sha256: Some(artifact.clone()),
            model_sha256: Some(model.clone()),
            data_sha256: None,
            pipeline_sha256: None,
            plan_sha256: Some(plan.clone()),
            output_sha256: Some(artifact.clone()),
            action_id: None,
            invariant,
            expect_invariant: expect.map(str::to_owned),
            expect_invariant_version: None,
            anchor_checkpoint: None,
            anchor_inclusion: None,
            receipt_envelope: None,
            receipt_envelope_mmr_proof: None,
            workload_identity: None,
        };

        let bare = judge(&request(None, None));
        assert_eq!(bare.components["llm_output"], "INCONCLUSIVE");
        assert_eq!(bare.overall, "INCONCLUSIVE");

        let named = judge(&request(
            Some(signed_verdict),
            Some(arkhe_flow::GATE0_INVARIANT_ID),
        ));
        assert_eq!(named.components["llm_output"], "PASS");
        assert_eq!(named.overall, "PASS");
        assert_eq!(named.persistence, "NOT_PERFORMED");
    }

    #[tokio::test]
    async fn health_serves_without_database_url() {
        let _env_lock = DATABASE_ENV_LOCK.lock().await;
        let previous = std::env::var("DATABASE_URL").ok();
        std::env::remove_var("DATABASE_URL");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let pool = connect_if_configured().await.unwrap();
        assert!(pool.is_none());
        tokio::spawn(async move {
            axum::serve(listener, router(pool)).await.unwrap();
        });
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut buffer = Vec::new();
        stream.read_to_end(&mut buffer).await.unwrap();
        let text = String::from_utf8(buffer).unwrap();
        assert!(text.contains("\"postgres\":\"absent\""), "{text}");
        assert!(text.contains("\"verify\":\"ready\""));
        if let Some(url) = previous {
            std::env::set_var("DATABASE_URL", url);
        }
    }

    #[test]
    fn mcp_tool_recomputes_the_lab_admission() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("arkhe-mcp-stdio-{stamp}"));
        emit_gate0(&dir).unwrap();
        let receipt: serde_json::Value =
            arkhe_flow::read_json(&dir.join("admission.json")).unwrap();
        let trust: serde_json::Value = arkhe_flow::read_json(&dir.join("trust.json")).unwrap();
        let response = handle_mcp_message(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "verify_receipt",
                "arguments": {
                    "receipt": receipt,
                    "trust": trust,
                    "expect_purpose": GATE0_PURPOSE,
                    "subject_sha256": sha256_hex(GATE0_SUBJECT),
                    "policy_sha256": sha256_hex(&policy_bytes())
                }
            }
        }))
        .unwrap();
        let text = response
            .pointer("/result/content/0/text")
            .and_then(|value| value.as_str())
            .unwrap();
        let verdict: serde_json::Value = serde_json::from_str(text).unwrap();
        assert_eq!(verdict["overall"], "PASS");
        assert_eq!(response["result"]["isError"], false);
        let _ = std::fs::remove_dir_all(dir);
    }

    async fn raw_http_request(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> (u16, String) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        stream.write_all(body).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8(buf).unwrap();
        let status = text
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap();
        (status, text)
    }

    /// P-03: Caller authentication separated from `X-Arkhe-Seat`:
    /// - Missing credential -> 401 before verdict or metering
    /// - Valid credential for inactive seat -> 403
    /// - Valid credential for seat A attempting to meter seat B -> 403 and 0 meter lines
    /// - Valid credential for active seat A -> 200 PASS and 1 meter line
    /// - `/health` declares `"auth":"operator-signed-token"`
    #[tokio::test]
    async fn p03_caller_auth_enforces_401_and_prevents_cross_seat_metering() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("arkhe-p03-http-{stamp}"));
        let meter_dir = dir.join("meter");
        emit_gate0(&dir).unwrap();

        let op_seed = [0x99u8; 32];
        let op_pub = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&op_seed)
                .verifying_key()
                .to_bytes(),
        );
        let auth_key = arkhe_platform::CallerAuthKey {
            schema: arkhe_platform::CALLER_AUTH_KEY_SCHEMA.into(),
            public_key_hex: op_pub,
        };
        let seats = arkhe_platform::SeatFile {
            schema: "arkhe-seats/v1".into(),
            seat_limit: 5,
            seats: vec![
                arkhe_platform::Seat {
                    id: "seat-a".into(),
                    label: "Seat A".into(),
                    active: true,
                },
                arkhe_platform::Seat {
                    id: "seat-b".into(),
                    label: "Seat B".into(),
                    active: true,
                },
                arkhe_platform::Seat {
                    id: "seat-off".into(),
                    label: "Inactive".into(),
                    active: false,
                },
            ],
        };
        let state = AppState {
            pool: None,
            platform: Some(arkhe_platform::Platform {
                seats,
                meter_dir: meter_dir.clone(),
            }),
            caller_auth: Some(auth_key),
            tenant_rosters: None,
            wormgraph: Arc::new(WormGraph::new()),
            cloud: CloudState::default(),
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router_with(state)).await.unwrap();
        });

        let (h_status, h_text) = raw_http_request(addr, "GET", "/health", &[], b"").await;
        assert_eq!(h_status, 200);
        assert!(
            h_text.contains("\"auth\":\"operator-signed-token\""),
            "{h_text}"
        );

        let receipt: Value = arkhe_flow::read_json(&dir.join("admission.json")).unwrap();
        let trust: Value = arkhe_flow::read_json(&dir.join("trust.json")).unwrap();
        let payload = serde_json::to_vec(&json!({
            "receipt": receipt,
            "trust": trust,
            "expect_purpose": GATE0_PURPOSE,
            "subject_sha256": sha256_hex(GATE0_SUBJECT),
            "policy_sha256": sha256_hex(&policy_bytes()),
        }))
        .unwrap();

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let tok_a = arkhe_platform::sign_caller_token(
            "seat-a",
            "svc-a",
            now - 60,
            now + 600,
            "n1",
            op_seed,
        )
        .unwrap();
        let tok_off = arkhe_platform::sign_caller_token(
            "seat-off",
            "svc-off",
            now - 60,
            now + 600,
            "n2",
            op_seed,
        )
        .unwrap();
        let auth_a = format!(
            "Bearer {}",
            hex::encode(serde_json::to_vec(&tok_a).unwrap())
        );
        let auth_off = format!(
            "Bearer {}",
            hex::encode(serde_json::to_vec(&tok_off).unwrap())
        );

        // 1. No credential -> 401 before verdict calculation or metering.
        let (s1, _) = raw_http_request(
            addr,
            "POST",
            "/v1/verify",
            &[("X-Arkhe-Seat", "seat-a"), ("Idempotency-Key", "k-unauth")],
            &payload,
        )
        .await;
        assert_eq!(s1, 401);

        // 2. Valid credential for inactive seat -> 403.
        let (s2, _) = raw_http_request(
            addr,
            "POST",
            "/v1/verify",
            &[
                ("Authorization", &auth_off),
                ("X-Arkhe-Seat", "seat-off"),
                ("Idempotency-Key", "k-inactive"),
            ],
            &payload,
        )
        .await;
        assert_eq!(s2, 403);

        // 3. Valid credential for seat-a attempting to meter seat-b -> 403 and 0 meter lines!
        let (s3, _) = raw_http_request(
            addr,
            "POST",
            "/v1/verify",
            &[
                ("Authorization", &auth_a),
                ("X-Arkhe-Seat", "seat-b"),
                ("Idempotency-Key", "k-cross-seat"),
            ],
            &payload,
        )
        .await;
        assert_eq!(s3, 403);
        assert!(
            !meter_dir.join("events.jsonl").exists(),
            "rejected cross-seat/unauth requests must write zero meter lines"
        );

        // 4. Valid credential matching active seat-a -> 200 PASS and exactly 1 meter line.
        let (s4, t4) = raw_http_request(
            addr,
            "POST",
            "/v1/verify",
            &[
                ("Authorization", &auth_a),
                ("X-Arkhe-Seat", "seat-a"),
                ("Idempotency-Key", "k-ok-1"),
            ],
            &payload,
        )
        .await;
        assert_eq!(s4, 200, "{t4}");
        assert!(t4.contains("\"overall\":\"PASS\""), "{t4}");
        let lines = std::fs::read_to_string(meter_dir.join("events.jsonl")).unwrap();
        assert_eq!(lines.lines().count(), 1);

        let _ = std::fs::remove_dir_all(dir);
    }

    /// P-05: Multi-tenant roster isolation and key-rotation continuity:
    /// - Receipt of tenant A verified against roster of tenant B -> `signer: FAIL`
    /// - Rotating tenant A's key does not invalidate old tenant A receipts when
    ///   verified against tenant A's named historical roster.
    #[test]
    fn p05_multi_tenant_rosters_isolate_tenants_and_preserve_rotation_history() {
        use arkhe_flow::{admission_body, secret_from_seed, sign_body, trust_from_secrets};

        let a_flow_v1 = secret_from_seed("flow", [0x11; 32]).unwrap();
        let a_stor_v1 = secret_from_seed("storage", [0x12; 32]).unwrap();
        let a_anch_v1 = secret_from_seed("anchor", [0x13; 32]).unwrap();
        let trust_a_v1 =
            trust_from_secrets("tenant-a-v1", &[a_flow_v1.clone(), a_stor_v1, a_anch_v1]).unwrap();

        let a_flow_v2 = secret_from_seed("flow", [0x21; 32]).unwrap();
        let a_stor_v2 = secret_from_seed("storage", [0x22; 32]).unwrap();
        let a_anch_v2 = secret_from_seed("anchor", [0x23; 32]).unwrap();
        let trust_a_v2 =
            trust_from_secrets("tenant-a-v2", &[a_flow_v2.clone(), a_stor_v2, a_anch_v2]).unwrap();

        let b_flow = secret_from_seed("flow", [0x31; 32]).unwrap();
        let b_stor = secret_from_seed("storage", [0x32; 32]).unwrap();
        let b_anch = secret_from_seed("anchor", [0x33; 32]).unwrap();
        let trust_b = trust_from_secrets("tenant-b-v1", &[b_flow, b_stor, b_anch]).unwrap();

        let mut tenants = BTreeMap::new();
        tenants.insert(
            "tenant-a".into(),
            vec![trust_a_v1.clone(), trust_a_v2.clone()],
        );
        tenants.insert("tenant-b".into(), vec![trust_b.clone()]);
        let rosters = TenantRosters {
            schema: TENANT_ROSTERS_SCHEMA.into(),
            tenants,
            ed25519_legacy_tenants: BTreeSet::from(["tenant-a".to_string()]),
        };

        let subj = sha256_hex(b"doc-a");
        let pol = sha256_hex(&policy_bytes());
        let receipt_a_v1 = sign_body(
            &a_flow_v1,
            &admission_body("tenant-a", "emit", &subj, &pol).unwrap(),
        )
        .unwrap();
        let receipt_a_v2 = sign_body(
            &a_flow_v2,
            &admission_body("tenant-a", "emit", &subj, &pol).unwrap(),
        )
        .unwrap();

        let valid_wi = WorkloadIdentity::new(
            "spiffe://arkhe.local/ns/tenant-a/sa/verifier",
            Digest32::blake3(b"P05:BIN", b"verifier-v1"),
            None,
            arkhe_core::WorkloadAttestationKind::AfirMlDsa65,
            Digest32::blake3(b"P05:QUOTE", b"quote-v1"),
        )
        .unwrap();

        let make_req =
            |receipt: Receipt, trust: Trust, purpose: &str, tenant: Option<&str>| VerifyRequest {
                receipt,
                trust,
                expect_purpose: Some(purpose.into()),
                tenant: tenant.map(str::to_owned),
                subject_sha256: Some(subj.clone()),
                policy_sha256: Some(pol.clone()),
                admission_id: None,
                commit_id: None,
                artifact_sha256: None,
                model_sha256: None,
                data_sha256: None,
                pipeline_sha256: None,
                plan_sha256: None,
                output_sha256: None,
                action_id: None,
                invariant: None,
                expect_invariant: None,
                expect_invariant_version: None,
                anchor_checkpoint: None,
                anchor_inclusion: None,
                receipt_envelope: None,
                receipt_envelope_mmr_proof: None,
                workload_identity: Some(valid_wi.clone()),
            };

        // Cross-tenant attempt: tenant A receipt against tenant B roster -> signer: FAIL.
        let cross = judge_with_rosters(
            &make_req(
                receipt_a_v1.clone(),
                trust_b.clone(),
                "tenant-b-v1",
                Some("tenant-b"),
            ),
            Some(&rosters),
        );
        assert_eq!(cross.components["signer"], "FAIL");
        assert_eq!(cross.overall, "FAIL");

        // Cross-tenant attempt passing tenant-a receipt with tenant-b's trust under tenant-a -> signer: FAIL.
        let spoof = judge_with_rosters(
            &make_req(
                receipt_a_v1.clone(),
                trust_b,
                "tenant-b-v1",
                Some("tenant-a"),
            ),
            Some(&rosters),
        );
        assert_eq!(spoof.components["signer"], "FAIL");
        assert_eq!(spoof.overall, "FAIL");

        // Key rotation: old tenant-a receipt still verifies against named trust_a_v1,
        // and new tenant-a receipt verifies against named trust_a_v2.
        let old_ok = judge_with_rosters(
            &make_req(receipt_a_v1, trust_a_v1, "tenant-a-v1", Some("tenant-a")),
            Some(&rosters),
        );
        assert_eq!(old_ok.components["signer"], "PASS");
        assert_eq!(old_ok.overall, "PASS");

        let new_ok = judge_with_rosters(
            &make_req(receipt_a_v2, trust_a_v2, "tenant-a-v2", Some("tenant-a")),
            Some(&rosters),
        );
        assert_eq!(new_ok.components["signer"], "PASS");
        assert_eq!(new_ok.overall, "PASS");
    }

    #[test]
    fn r02_judge_and_mcp_enforce_expect_invariant_version() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("arkhe-mcp-r02-{stamp}"));
        emit_gate0(&dir).unwrap();
        let trust: arkhe_flow::Trust = arkhe_flow::read_json(&dir.join("trust.json")).unwrap();
        let action: Receipt = arkhe_flow::read_json(&dir.join("action.json")).unwrap();
        let signed_verdict: Receipt = arkhe_flow::read_json(&dir.join("verdict.json")).unwrap();
        let artifact = sha256_hex(&std::fs::read(dir.join("artifact.bin")).unwrap());
        let plan = sha256_hex(&std::fs::read(dir.join("plan.json")).unwrap());
        let model = sha256_hex(&std::fs::read(dir.join("model.json")).unwrap());
        let _ = std::fs::remove_dir_all(&dir);

        let make_req = |expect_version: Option<&str>| VerifyRequest {
            receipt: action.clone(),
            trust: trust.clone(),
            expect_purpose: Some(GATE0_PURPOSE.to_string()),
            tenant: None,
            subject_sha256: None,
            policy_sha256: None,
            admission_id: None,
            commit_id: None,
            artifact_sha256: Some(artifact.clone()),
            model_sha256: Some(model.clone()),
            data_sha256: None,
            pipeline_sha256: None,
            plan_sha256: Some(plan.clone()),
            output_sha256: Some(artifact.clone()),
            action_id: None,
            invariant: Some(signed_verdict.clone()),
            expect_invariant: Some(arkhe_flow::GATE0_INVARIANT_ID.to_string()),
            expect_invariant_version: expect_version.map(str::to_owned),
            anchor_checkpoint: None,
            anchor_inclusion: None,
            receipt_envelope: None,
            receipt_envelope_mmr_proof: None,
            workload_identity: None,
        };

        let ok = judge(&make_req(Some(arkhe_flow::GATE0_INVARIANT_VERSION)));
        assert_eq!(ok.components["llm_output"], "PASS");
        assert_eq!(ok.overall, "PASS");

        let bad = judge(&make_req(Some("2.0.0")));
        assert_eq!(bad.components["llm_output"], "FAIL");
        assert_eq!(bad.overall, "FAIL");
        assert!(
            bad.notes
                .iter()
                .any(|n| n.contains("1.0.0") && n.contains("2.0.0")),
            "expected both versions in notes: {:?}",
            bad.notes
        );

        let mcp_call = |expect_version: &str| {
            let response = handle_mcp_message(&json!({
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {
                    "name": "verify_receipt",
                    "arguments": {
                        "receipt": action,
                        "trust": trust,
                        "expect_purpose": GATE0_PURPOSE,
                        "artifact_sha256": artifact,
                        "model_sha256": model,
                        "plan_sha256": plan,
                        "output_sha256": artifact,
                        "invariant": signed_verdict,
                        "expect_invariant": arkhe_flow::GATE0_INVARIANT_ID,
                        "expect_invariant_version": expect_version
                    }
                }
            }))
            .unwrap();
            assert_eq!(response["result"]["isError"], false);
            let text = response
                .pointer("/result/content/0/text")
                .and_then(Value::as_str)
                .unwrap();
            serde_json::from_str::<Value>(text).unwrap()
        };

        let mcp_ok = mcp_call("1.0.0");
        assert_eq!(mcp_ok["overall"], "PASS");
        assert_eq!(mcp_ok["components"]["llm_output"], "PASS");

        let mcp_bad = mcp_call("2.0.0");
        assert_eq!(mcp_bad["overall"], "FAIL");
        assert_eq!(mcp_bad["components"]["llm_output"], "FAIL");
    }

    #[tokio::test]
    async fn cloud_oidc_revocation_rate_limit_broker_metering_and_prometheus_metrics() {
        use std::sync::Arc;

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("arkhe-cloud-http-{stamp}"));
        emit_gate0(&dir).unwrap();

        let idp_seed = [0x55u8; 32];
        let idp_pub = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&idp_seed)
                .verifying_key()
                .to_bytes(),
        );
        let oidc = arkhe_platform::OidcConfig {
            schema: arkhe_platform::OIDC_CONFIG_SCHEMA.into(),
            issuer: "https://idp.arkhe.cloud".into(),
            audience: "arkhe-verify-api".into(),
            clock_skew_seconds: 30,
            jwks: vec![arkhe_platform::JwkEd25519 {
                kid: "idp-1".into(),
                public_key_hex: idp_pub,
                active: true,
            }],
        };
        let broker = Arc::new(arkhe_platform::InMemoryBroker::new());
        let entitlement_cache = Arc::new(arkhe_platform::EntitlementCache::new());
        let meter_publisher = Arc::new(arkhe_platform::MeterPublisher::new(
            broker.clone(),
            arkhe_platform::BrokerOutagePolicy::FailClosed,
        ));
        let state = AppState {
            pool: None,
            platform: None,
            caller_auth: None,
            tenant_rosters: None,
            wormgraph: Arc::new(WormGraph::new()),
            cloud: CloudState {
                oidc: Some(oidc.clone()),
                kms_keyring: None,
                caller_token_signing_seed: None,
                revocations: Some(Arc::new(arkhe_platform::RevocationList::new())),
                rate_limiter: Some(Arc::new(
                    arkhe_platform::TenantRateLimiter::new(2, 1).unwrap(),
                )),
                entitlement_cache: Some(entitlement_cache),
                meter_publisher: Some(meter_publisher),
                broker: Some(broker.clone()),
                stripe_billing: None,
                stripe_checkout: None,
                stripe_client: None,
                billing_ledger: None,
                api_keys: Arc::new(ApiKeyStore::new()),
                metrics: Arc::new(MetricsRegistry::default()),
                ..CloudState::default()
            },
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router_with(state)).await.unwrap();
        });

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let claims_a = arkhe_platform::OidcClaims {
            iss: oidc.issuer.clone(),
            aud: oidc.audience.clone(),
            sub: "svc-acme".into(),
            jti: "jti-acme-1".into(),
            iat: now - 10,
            nbf: Some(now - 10),
            exp: now + 600,
            tenant: "acme".into(),
            seat: "acme-prod".into(),
            roles: vec!["verifier".into()],
        };
        let claims_b = arkhe_platform::OidcClaims {
            sub: "svc-beta".into(),
            jti: "jti-beta-1".into(),
            tenant: "beta".into(),
            seat: "beta-prod".into(),
            ..claims_a.clone()
        };
        let jwt_a = format!(
            "Bearer {}",
            arkhe_platform::sign_oidc_jwt("idp-1", &claims_a, idp_seed).unwrap()
        );
        let jwt_b = format!(
            "Bearer {}",
            arkhe_platform::sign_oidc_jwt("idp-1", &claims_b, idp_seed).unwrap()
        );

        let receipt: Value = arkhe_flow::read_json(&dir.join("admission.json")).unwrap();
        let trust: Value = arkhe_flow::read_json(&dir.join("trust.json")).unwrap();
        let payload = serde_json::to_vec(&json!({
            "receipt": receipt,
            "trust": trust,
            "expect_purpose": GATE0_PURPOSE,
            "subject_sha256": sha256_hex(GATE0_SUBJECT),
            "policy_sha256": sha256_hex(&policy_bytes()),
        }))
        .unwrap();

        // 1. Traceparent propagation + OIDC auth + durable broker metering (2 requests consume tenant A capacity).
        let incoming_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let (s1, t1) = raw_http_request(
            addr,
            "POST",
            "/v1/verify",
            &[
                ("Authorization", &jwt_a),
                ("Idempotency-Key", "k-a-1"),
                ("traceparent", incoming_tp),
            ],
            &payload,
        )
        .await;
        assert_eq!(s1, 200, "{t1}");
        assert!(t1.contains("\"overall\":\"PASS\""));

        let (s2, _) = raw_http_request(
            addr,
            "POST",
            "/v1/verify",
            &[("Authorization", &jwt_a), ("Idempotency-Key", "k-a-2")],
            &payload,
        )
        .await;
        assert_eq!(s2, 200);

        // 2. Third burst request for tenant A -> 429 Too Many Requests.
        let (s3, t3) = raw_http_request(
            addr,
            "POST",
            "/v1/verify",
            &[("Authorization", &jwt_a), ("Idempotency-Key", "k-a-3")],
            &payload,
        )
        .await;
        assert_eq!(s3, 429, "{t3}");
        assert!(t3.to_ascii_lowercase().contains("retry-after:"));

        // Tenant B is NOT rate-limited by tenant A.
        let (sb, _) = raw_http_request(
            addr,
            "POST",
            "/v1/verify",
            &[("Authorization", &jwt_b), ("Idempotency-Key", "k-b-1")],
            &payload,
        )
        .await;
        assert_eq!(sb, 200);

        // 3. Revoke tenant B's token via POST /v1/auth/revoke with an operator JWT -> subsequent request gets 401.
        let claims_op = arkhe_platform::OidcClaims {
            sub: "svc-operator".into(),
            jti: "jti-op-1".into(),
            roles: vec!["operator".into()],
            ..claims_a.clone()
        };
        let jwt_op = format!(
            "Bearer {}",
            arkhe_platform::sign_oidc_jwt("idp-1", &claims_op, idp_seed).unwrap()
        );
        let revoke_body = serde_json::to_vec(&json!({
            "token_id": "jti-beta-1",
            "expires_at": now + 600
        }))
        .unwrap();
        let (sr, tr) = raw_http_request(
            addr,
            "POST",
            "/v1/auth/revoke",
            &[("Authorization", &jwt_op)],
            &revoke_body,
        )
        .await;
        assert_eq!(sr, 200, "{tr}");

        let (sb_revoked, _) = raw_http_request(
            addr,
            "POST",
            "/v1/verify",
            &[("Authorization", &jwt_b), ("Idempotency-Key", "k-b-2")],
            &payload,
        )
        .await;
        assert_eq!(sb_revoked, 401);

        // 4. Consolidated /v1/billing/account requires authentication (401 without token).
        let (status, _) = raw_http_request(addr, "GET", "/v1/billing/account", &[], b"").await;
        assert_eq!(
            status, 401,
            "expected 401 for unauthenticated GET /v1/billing/account"
        );

        // Verify durable meter events published to broker with tenant_id and idempotency_key.
        let published = broker.published_meter_events();
        assert_eq!(published.len(), 3, "expected 3 meter events: {published:?}");
        assert_eq!(published[0].tenant_id, "acme");
        assert_eq!(published[0].idempotency_key, "k-a-1");
        assert_eq!(published[1].tenant_id, "acme");
        assert_eq!(published[1].idempotency_key, "k-a-2");
        assert_eq!(published[2].tenant_id, "beta");
        assert_eq!(published[2].idempotency_key, "k-b-1");

        // 5. Prometheus /metrics & /readyz report live counters.
        let (sr_ready, tr_ready) = raw_http_request(addr, "GET", "/readyz", &[], b"").await;
        assert_eq!(sr_ready, 200);
        assert!(tr_ready.contains("\"ready\":true"));

        let (sm, tm) = raw_http_request(addr, "GET", "/metrics", &[], b"").await;
        assert_eq!(sm, 200);
        assert!(
            tm.contains("arkhe_verify_requests_total{overall=\"PASS\"} 3"),
            "{tm}"
        );
        assert!(tm.contains("arkhe_rate_limit_rejections_total 1"), "{tm}");
        assert!(
            tm.contains("arkhe_auth_rejections_total{reason=\"revoked\"} 1"),
            "{tm}"
        );
        assert!(tm.contains("arkhe_meter_events_published_total 3"), "{tm}");
        assert!(tm.contains("http_requests_total"), "{tm}");
        assert!(tm.contains("http_request_duration_seconds_bucket"), "{tm}");
        assert!(tm.contains("service=\"arkhe-verify\""), "{tm}");

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn entitlement_cache_blocks_inactive_tenants_and_updates_across_pods_via_broker() {
        use arkhe_platform::BillingEventBroker;
        use std::sync::Arc;

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("arkhe-entitlement-fanout-{stamp}"));
        emit_gate0(&dir).unwrap();

        let idp_seed = [0x66u8; 32];
        let idp_pub = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&idp_seed)
                .verifying_key()
                .to_bytes(),
        );
        let oidc = arkhe_platform::OidcConfig {
            schema: arkhe_platform::OIDC_CONFIG_SCHEMA.into(),
            issuer: "https://idp.arkhe.cloud".into(),
            audience: "arkhe-verify-api".into(),
            clock_skew_seconds: 30,
            jwks: vec![arkhe_platform::JwkEd25519 {
                kid: "idp-1".into(),
                public_key_hex: idp_pub,
                active: true,
            }],
        };

        let broker = Arc::new(arkhe_platform::InMemoryBroker::new());
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let mut addrs = Vec::new();
        let mut tasks = Vec::new();
        for idx in 0..2 {
            let cache = Arc::new(arkhe_platform::EntitlementCache::new());
            let metrics = Arc::new(MetricsRegistry::default());
            tasks.push(crate::cloud::spawn_entitlement_subscriber(
                broker.clone(),
                cache.clone(),
                format!("pod-{idx}"),
                shutdown_rx.clone(),
            ));
            let state = AppState {
                pool: None,
                platform: None,
                caller_auth: None,
                tenant_rosters: None,
                wormgraph: Arc::new(WormGraph::new()),
                cloud: CloudState {
                    oidc: Some(oidc.clone()),
                    entitlement_cache: Some(cache),
                    meter_publisher: Some(Arc::new(arkhe_platform::MeterPublisher::new(
                        broker.clone(),
                        arkhe_platform::BrokerOutagePolicy::FailClosed,
                    ))),
                    metrics,
                    ..CloudState::default()
                },
            };
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                axum::serve(listener, router_with(state)).await.unwrap();
            });
            addrs.push(addr);
        }
        // Allow subscriber tasks to register before publishing.
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let claims = arkhe_platform::OidcClaims {
            iss: oidc.issuer.clone(),
            aud: oidc.audience.clone(),
            sub: "svc-acme".into(),
            jti: "jti-acme-ent".into(),
            iat: now - 10,
            nbf: Some(now - 10),
            exp: now + 600,
            tenant: "acme".into(),
            seat: "acme-prod".into(),
            roles: vec!["verifier".into()],
        };
        let jwt = format!(
            "Bearer {}",
            arkhe_platform::sign_oidc_jwt("idp-1", &claims, idp_seed).unwrap()
        );
        let receipt: Value = arkhe_flow::read_json(&dir.join("admission.json")).unwrap();
        let trust: Value = arkhe_flow::read_json(&dir.join("trust.json")).unwrap();
        let payload = serde_json::to_vec(&json!({
            "receipt": receipt,
            "trust": trust,
            "expect_purpose": GATE0_PURPOSE,
            "subject_sha256": sha256_hex(GATE0_SUBJECT),
            "policy_sha256": sha256_hex(&policy_bytes()),
        }))
        .unwrap();

        // Broadcast canceled status -> both pods reject with 402 SUBSCRIPTION_INACTIVE.
        let t1 = chrono::DateTime::from_timestamp(1_700_000_100, 0).unwrap();
        broker
            .publish_entitlement_update(&arkhe_platform::EntitlementUpdateEvent {
                schema: arkhe_platform::ENTITLEMENT_UPDATE_SCHEMA.into(),
                event_id: "evt_cancel_1".into(),
                tenant_id: "acme".into(),
                plan_tier: "pro".into(),
                status: "canceled".into(),
                stripe_customer_id: Some("cus_acme".into()),
                stripe_subscription_id: Some("sub_acme".into()),
                updated_at: t1,
            })
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;

        for (idx, addr) in addrs.iter().enumerate() {
            let (status, body) = raw_http_request(
                *addr,
                "POST",
                "/v1/verify",
                &[
                    ("Authorization", &jwt),
                    ("Idempotency-Key", &format!("blocked-{idx}")),
                ],
                &payload,
            )
            .await;
            assert_eq!(status, 402, "pod {idx}: {body}");
            assert!(body.contains("SUBSCRIPTION_INACTIVE"), "pod {idx}: {body}");
        }
        assert!(broker.published_meter_events().is_empty());

        // Broadcast active status -> both pods accept with 200 and publish meter events.
        let t2 = chrono::DateTime::from_timestamp(1_700_000_200, 0).unwrap();
        broker
            .publish_entitlement_update(&arkhe_platform::EntitlementUpdateEvent {
                schema: arkhe_platform::ENTITLEMENT_UPDATE_SCHEMA.into(),
                event_id: "evt_active_2".into(),
                tenant_id: "acme".into(),
                plan_tier: "pro".into(),
                status: "active".into(),
                stripe_customer_id: Some("cus_acme".into()),
                stripe_subscription_id: Some("sub_acme".into()),
                updated_at: t2,
            })
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;

        for (idx, addr) in addrs.iter().enumerate() {
            let (status, body) = raw_http_request(
                *addr,
                "POST",
                "/v1/verify",
                &[
                    ("Authorization", &jwt),
                    ("Idempotency-Key", &format!("allowed-{idx}")),
                ],
                &payload,
            )
            .await;
            assert_eq!(status, 200, "pod {idx}: {body}");
        }
        assert_eq!(broker.published_meter_events().len(), 2);

        let _ = shutdown_tx.send(true);
        for task in tasks {
            task.abort();
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn broker_outage_fail_closed_and_bounded_spill_policies() {
        use std::sync::Arc;

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("arkhe-broker-outage-{stamp}"));
        emit_gate0(&dir).unwrap();

        let idp_seed = [0x77u8; 32];
        let idp_pub = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&idp_seed)
                .verifying_key()
                .to_bytes(),
        );
        let oidc = arkhe_platform::OidcConfig {
            schema: arkhe_platform::OIDC_CONFIG_SCHEMA.into(),
            issuer: "https://idp.arkhe.cloud".into(),
            audience: "arkhe-verify-api".into(),
            clock_skew_seconds: 30,
            jwks: vec![arkhe_platform::JwkEd25519 {
                kid: "idp-1".into(),
                public_key_hex: idp_pub,
                active: true,
            }],
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let claims = arkhe_platform::OidcClaims {
            iss: oidc.issuer.clone(),
            aud: oidc.audience.clone(),
            sub: "svc-acme".into(),
            jti: "jti-outage".into(),
            iat: now - 10,
            nbf: Some(now - 10),
            exp: now + 600,
            tenant: "acme".into(),
            seat: "acme-prod".into(),
            roles: vec!["verifier".into()],
        };
        let jwt = format!(
            "Bearer {}",
            arkhe_platform::sign_oidc_jwt("idp-1", &claims, idp_seed).unwrap()
        );
        let receipt: Value = arkhe_flow::read_json(&dir.join("admission.json")).unwrap();
        let trust: Value = arkhe_flow::read_json(&dir.join("trust.json")).unwrap();
        let payload = serde_json::to_vec(&json!({
            "receipt": receipt,
            "trust": trust,
            "expect_purpose": GATE0_PURPOSE,
            "subject_sha256": sha256_hex(GATE0_SUBJECT),
            "policy_sha256": sha256_hex(&policy_bytes()),
        }))
        .unwrap();

        // 1. Fail-closed outage policy returns HTTP 503 when broker is unreachable.
        let broker_fc = Arc::new(arkhe_platform::InMemoryBroker::new());
        broker_fc.set_reachable(false);
        let state_fc = AppState {
            pool: None,
            platform: None,
            caller_auth: None,
            tenant_rosters: None,
            wormgraph: Arc::new(WormGraph::new()),
            cloud: CloudState {
                oidc: Some(oidc.clone()),
                meter_publisher: Some(Arc::new(arkhe_platform::MeterPublisher::new(
                    broker_fc.clone(),
                    arkhe_platform::BrokerOutagePolicy::FailClosed,
                ))),
                ..CloudState::default()
            },
        };
        let listener_fc = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_fc = listener_fc.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener_fc, router_with(state_fc))
                .await
                .unwrap();
        });
        let (status_fc, body_fc) = raw_http_request(
            addr_fc,
            "POST",
            "/v1/verify",
            &[("Authorization", &jwt), ("Idempotency-Key", "fc-1")],
            &payload,
        )
        .await;
        assert_eq!(status_fc, 503, "{body_fc}");
        assert!(body_fc.contains("BILLING_BROKER_UNAVAILABLE"), "{body_fc}");

        // 2. Bounded spill policy accepts up to max_events while broker is down, then fails closed,
        // and replays spilled events upon recovery.
        let broker_spill = Arc::new(arkhe_platform::InMemoryBroker::new());
        broker_spill.set_reachable(false);
        let spill_path = dir.join("meter-spill.jsonl");
        let publisher_spill = Arc::new(arkhe_platform::MeterPublisher::new(
            broker_spill.clone(),
            arkhe_platform::BrokerOutagePolicy::BoundedSpill {
                path: spill_path,
                max_events: 2,
            },
        ));
        let state_spill = AppState {
            pool: None,
            platform: None,
            caller_auth: None,
            tenant_rosters: None,
            wormgraph: Arc::new(WormGraph::new()),
            cloud: CloudState {
                oidc: Some(oidc),
                meter_publisher: Some(publisher_spill.clone()),
                ..CloudState::default()
            },
        };
        let listener_spill = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_spill = listener_spill.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener_spill, router_with(state_spill))
                .await
                .unwrap();
        });

        for key in ["spill-1", "spill-2"] {
            let (s, b) = raw_http_request(
                addr_spill,
                "POST",
                "/v1/verify",
                &[("Authorization", &jwt), ("Idempotency-Key", key)],
                &payload,
            )
            .await;
            assert_eq!(s, 200, "key={key}: {b}");
        }
        let (s_full, b_full) = raw_http_request(
            addr_spill,
            "POST",
            "/v1/verify",
            &[("Authorization", &jwt), ("Idempotency-Key", "spill-3")],
            &payload,
        )
        .await;
        assert_eq!(s_full, 503, "{b_full}");
        assert!(b_full.contains("BILLING_BROKER_UNAVAILABLE"), "{b_full}");

        broker_spill.set_reachable(true);
        let drained = publisher_spill.drain_spill().await.unwrap();
        assert_eq!(drained, 2);
        let events = broker_spill.published_meter_events();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].idempotency_key, "spill-1");
        assert_eq!(events[1].idempotency_key, "spill-2");

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn l10n_http_errors_negotiate_accept_language_and_emit_headers() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("arkhe-l10n-http-{stamp}"));
        let meter_dir = dir.join("meter");
        emit_gate0(&dir).unwrap();

        let op_seed = [0x88u8; 32];
        let op_pub = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&op_seed)
                .verifying_key()
                .to_bytes(),
        );
        let state = AppState {
            pool: None,
            platform: Some(arkhe_platform::Platform {
                seats: arkhe_platform::SeatFile {
                    schema: "arkhe-seats/v1".into(),
                    seat_limit: 5,
                    seats: vec![arkhe_platform::Seat {
                        id: "seat-a".into(),
                        label: "Seat A".into(),
                        active: true,
                    }],
                },
                meter_dir,
            }),
            caller_auth: Some(arkhe_platform::CallerAuthKey {
                schema: arkhe_platform::CALLER_AUTH_KEY_SCHEMA.into(),
                public_key_hex: op_pub,
            }),
            tenant_rosters: None,
            wormgraph: Arc::new(WormGraph::new()),
            cloud: CloudState::default(),
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router_with(state)).await.unwrap();
        });

        let receipt: Value = arkhe_flow::read_json(&dir.join("admission.json")).unwrap();
        let trust: Value = arkhe_flow::read_json(&dir.join("trust.json")).unwrap();
        let payload = serde_json::to_vec(&json!({
            "receipt": receipt,
            "trust": trust,
            "expect_purpose": GATE0_PURPOSE,
            "subject_sha256": sha256_hex(GATE0_SUBJECT),
            "policy_sha256": sha256_hex(&policy_bytes()),
        }))
        .unwrap();

        // Default (no Accept-Language) -> pt-BR
        let (status_pt, raw_pt) = raw_http_request(
            addr,
            "POST",
            "/v1/verify",
            &[("X-Arkhe-Seat", "seat-a"), ("Idempotency-Key", "l10n-pt")],
            &payload,
        )
        .await;
        assert_eq!(status_pt, 401, "{raw_pt}");
        assert!(
            raw_pt
                .to_ascii_lowercase()
                .contains("content-language: pt-br"),
            "{raw_pt}"
        );
        assert!(
            raw_pt
                .to_ascii_lowercase()
                .contains("vary: accept-language"),
            "{raw_pt}"
        );
        let body_pt: Value =
            serde_json::from_str(raw_pt.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(body_pt["code"], "AUTH_REQUIRED");
        assert_eq!(body_pt["error"], body_pt["message"]);
        assert!(
            body_pt["message"]
                .as_str()
                .unwrap()
                .contains("Autenticação"),
            "{body_pt}"
        );

        // Explicit Accept-Language: en-US -> same code, English message
        let (status_en, raw_en) = raw_http_request(
            addr,
            "POST",
            "/v1/verify",
            &[
                ("Accept-Language", "en-US,en;q=0.9"),
                ("X-Arkhe-Seat", "seat-a"),
                ("Idempotency-Key", "l10n-en"),
            ],
            &payload,
        )
        .await;
        assert_eq!(status_en, 401, "{raw_en}");
        assert!(
            raw_en
                .to_ascii_lowercase()
                .contains("content-language: en-us"),
            "{raw_en}"
        );
        assert!(
            raw_en
                .to_ascii_lowercase()
                .contains("vary: accept-language"),
            "{raw_en}"
        );
        let body_en: Value =
            serde_json::from_str(raw_en.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(body_en["code"], "AUTH_REQUIRED");
        assert_eq!(body_en["error"], body_en["message"]);
        assert!(
            body_en["message"]
                .as_str()
                .unwrap()
                .contains("Caller authentication"),
            "{body_en}"
        );

        // Multi-tenant localized notes in both locales
        let empty_rosters = TenantRosters {
            schema: TENANT_ROSTERS_SCHEMA.into(),
            tenants: BTreeMap::new(),
            ed25519_legacy_tenants: BTreeSet::new(),
        };
        let req_obj: VerifyRequest = serde_json::from_slice(&payload).unwrap();
        let v_pt =
            judge_with_rosters_localized(&req_obj, Some(&empty_rosters), arkhe_l10n::Locale::PtBr);
        assert_eq!(v_pt.overall, "FAIL");
        assert!(
            v_pt.notes
                .iter()
                .any(|n| n.contains("catálogo de confiança")),
            "{:?}",
            v_pt.notes
        );
        let v_en =
            judge_with_rosters_localized(&req_obj, Some(&empty_rosters), arkhe_l10n::Locale::EnUs);
        assert_eq!(v_en.overall, "FAIL");
        assert!(
            v_en.notes.iter().any(|n| n.contains("trust roster")),
            "{:?}",
            v_en.notes
        );

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn mint_caller_token_verifies_statelessly_and_revokes_immediately() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("arkhe-mint-http-{stamp}"));
        emit_gate0(&dir).unwrap();

        let idp_seed = [0x61u8; 32];
        let idp_pub = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&idp_seed)
                .verifying_key()
                .to_bytes(),
        );
        let kms_seed = [0x72u8; 32];
        let kms_pub = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&kms_seed)
                .verifying_key()
                .to_bytes(),
        );
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        let oidc = arkhe_platform::OidcConfig {
            schema: arkhe_platform::OIDC_CONFIG_SCHEMA.into(),
            issuer: "https://idp.arkhe.cloud".into(),
            audience: "arkhe-verify-api".into(),
            clock_skew_seconds: 30,
            jwks: vec![arkhe_platform::JwkEd25519 {
                kid: "idp-mint".into(),
                public_key_hex: idp_pub,
                active: true,
            }],
        };
        let keyring = arkhe_platform::KmsKeyRing {
            schema: arkhe_platform::KMS_KEYRING_SCHEMA.into(),
            custody_scope: "operator-auth-only".into(),
            keys: vec![arkhe_platform::KmsKeyVersion {
                kid: "kms-active-1".into(),
                kms_key_arn: "arn:aws:kms:us-east-1:111122223333:key/active-1".into(),
                public_key_hex: kms_pub,
                status: arkhe_platform::KmsKeyStatus::Active,
                created_at: now - 3600,
                rotates_at: now + 86_400,
                expires_at: now + 172_800,
            }],
        };
        let state = AppState {
            pool: None,
            platform: None,
            caller_auth: None,
            tenant_rosters: None,
            wormgraph: Arc::new(WormGraph::new()),
            cloud: CloudState {
                oidc: Some(oidc.clone()),
                kms_keyring: Some(keyring),
                caller_token_signing_seed: Some(cloud::OperatorSigningSeed::from_bytes(kms_seed)),
                revocations: Some(Arc::new(arkhe_platform::RevocationList::new())),
                ..CloudState::default()
            },
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router_with(state)).await.unwrap();
        });

        let claims = arkhe_platform::OidcClaims {
            iss: oidc.issuer.clone(),
            aud: oidc.audience.clone(),
            sub: "dev-user".into(),
            jti: "jti-dev-1".into(),
            iat: now - 10,
            nbf: Some(now - 10),
            exp: now + 600,
            tenant: "acme".into(),
            seat: "prod-core-01".into(),
            roles: vec!["developer".into()],
        };
        let oidc_bearer = format!(
            "Bearer {}",
            arkhe_platform::sign_oidc_jwt("idp-mint", &claims, idp_seed).unwrap()
        );

        // 1. Unauthenticated mint fails with 401.
        let mint_payload = serde_json::to_vec(&json!({
            "seat": "prod-core-01",
            "subject": "agent-verifier-ci",
            "scopes": ["verify:read"],
            "ttl_seconds": 3600
        }))
        .unwrap();
        let (s_unauth, _) =
            raw_http_request(addr, "POST", "/v1/auth/tokens", &[], &mint_payload).await;
        assert_eq!(s_unauth, 401);

        // 2. TTL > 24h fails with 400.
        let bad_ttl_payload = serde_json::to_vec(&json!({
            "seat": "prod-core-01",
            "subject": "agent-verifier-ci",
            "ttl_seconds": 90_000
        }))
        .unwrap();
        let (s_ttl, _) = raw_http_request(
            addr,
            "POST",
            "/v1/auth/tokens",
            &[("Authorization", &oidc_bearer)],
            &bad_ttl_payload,
        )
        .await;
        assert_eq!(s_ttl, 400);

        // 3. Valid OIDC caller mints a short-lived CallerToken -> 201 Created.
        let (s_mint, raw_mint) = raw_http_request(
            addr,
            "POST",
            "/v1/auth/tokens",
            &[("Authorization", &oidc_bearer)],
            &mint_payload,
        )
        .await;
        assert_eq!(s_mint, 201, "{raw_mint}");
        let minted: Value =
            serde_json::from_str(raw_mint.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(minted["kid"], "kms-active-1");
        assert_eq!(minted["seat"], "prod-core-01");
        assert_eq!(minted["scopes"], json!(["verify:read"]));
        let minted_bearer = format!("Bearer {}", minted["token"].as_str().unwrap());
        let nonce = minted["nonce"].as_str().unwrap().to_string();
        let expires_at = minted["expires_at"].as_i64().unwrap();

        // 4. Minted CallerToken authenticates statelessly against POST /v1/verify -> 200 PASS.
        let receipt: Value = arkhe_flow::read_json(&dir.join("admission.json")).unwrap();
        let trust: Value = arkhe_flow::read_json(&dir.join("trust.json")).unwrap();
        let verify_payload = serde_json::to_vec(&json!({
            "receipt": receipt,
            "trust": trust,
            "expect_purpose": GATE0_PURPOSE,
            "subject_sha256": sha256_hex(GATE0_SUBJECT),
            "policy_sha256": sha256_hex(&policy_bytes()),
        }))
        .unwrap();
        let (s_verify, raw_verify) = raw_http_request(
            addr,
            "POST",
            "/v1/verify",
            &[("Authorization", &minted_bearer)],
            &verify_payload,
        )
        .await;
        assert_eq!(s_verify, 200, "{raw_verify}");
        assert!(raw_verify.contains("\"overall\":\"PASS\""), "{raw_verify}");

        // 5. Token with only billing:read scope is rejected on /v1/verify with 403 INSUFFICIENT_SCOPE.
        let billing_only = serde_json::to_vec(&json!({
            "seat": "prod-core-01",
            "subject": "billing-reporter",
            "scopes": ["billing:read"],
            "ttl_seconds": 900
        }))
        .unwrap();
        let (s_bm, raw_bm) = raw_http_request(
            addr,
            "POST",
            "/v1/auth/tokens",
            &[("Authorization", &oidc_bearer)],
            &billing_only,
        )
        .await;
        assert_eq!(s_bm, 201, "{raw_bm}");
        let bm_json: Value =
            serde_json::from_str(raw_bm.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        let bm_bearer = format!("Bearer {}", bm_json["token"].as_str().unwrap());
        let (s_forbid, raw_forbid) = raw_http_request(
            addr,
            "POST",
            "/v1/verify",
            &[("Authorization", &bm_bearer)],
            &verify_payload,
        )
        .await;
        assert_eq!(s_forbid, 403, "{raw_forbid}");
        assert!(raw_forbid.contains("INSUFFICIENT_SCOPE"), "{raw_forbid}");

        // 6. Revoking minted token nonce with an operator JWT causes subsequent /v1/verify to fail with 401 TOKEN_REVOKED.
        let op_claims = arkhe_platform::OidcClaims {
            sub: "op-user".into(),
            jti: "jti-op-mint-1".into(),
            roles: vec!["operator".into()],
            ..claims.clone()
        };
        let op_bearer = format!(
            "Bearer {}",
            arkhe_platform::sign_oidc_jwt("idp-mint", &op_claims, idp_seed).unwrap()
        );
        let revoke_body = serde_json::to_vec(&json!({
            "token_id": nonce,
            "expires_at": expires_at,
        }))
        .unwrap();
        let (s_rev, raw_rev) = raw_http_request(
            addr,
            "POST",
            "/v1/auth/revoke",
            &[("Authorization", &op_bearer)],
            &revoke_body,
        )
        .await;
        assert_eq!(s_rev, 200, "{raw_rev}");

        let (s_after, raw_after) = raw_http_request(
            addr,
            "POST",
            "/v1/verify",
            &[("Authorization", &minted_bearer)],
            &verify_payload,
        )
        .await;
        assert_eq!(s_after, 401, "{raw_after}");
        assert!(raw_after.contains("TOKEN_REVOKED"), "{raw_after}");

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn auth_scope_and_seat_guards_block_privilege_escalation() {
        let idp_seed = [0x81u8; 32];
        let idp_pub = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&idp_seed)
                .verifying_key()
                .to_bytes(),
        );
        let kms_seed = [0x92u8; 32];
        let kms_pub = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&kms_seed)
                .verifying_key()
                .to_bytes(),
        );
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        let oidc = arkhe_platform::OidcConfig {
            schema: arkhe_platform::OIDC_CONFIG_SCHEMA.into(),
            issuer: "https://idp.arkhe.cloud".into(),
            audience: "arkhe-verify-api".into(),
            clock_skew_seconds: 30,
            jwks: vec![arkhe_platform::JwkEd25519 {
                kid: "idp-guard".into(),
                public_key_hex: idp_pub,
                active: true,
            }],
        };
        let keyring = arkhe_platform::KmsKeyRing {
            schema: arkhe_platform::KMS_KEYRING_SCHEMA.into(),
            custody_scope: "operator-auth-only".into(),
            keys: vec![arkhe_platform::KmsKeyVersion {
                kid: "kms-guard-1".into(),
                kms_key_arn: "arn:aws:kms:us-east-1:111122223333:key/guard-1".into(),
                public_key_hex: kms_pub,
                status: arkhe_platform::KmsKeyStatus::Active,
                created_at: now - 3600,
                rotates_at: now + 86_400,
                expires_at: now + 172_800,
            }],
        };
        let api_keys = Arc::new(ApiKeyStore::new());
        let verify_only_key = api_keys
            .create(
                None,
                "acme",
                "seat-a",
                &api_keys::CreateApiKeyRequest {
                    name: "verify-worker".into(),
                    seat: Some("seat-a".into()),
                    scopes: Some(vec!["verify:read".into()]),
                    environment: Some("test".into()),
                    expires_in_days: Some(30),
                    expires_at: None,
                },
            )
            .await
            .unwrap();
        let keys_manage_key = api_keys
            .create(
                None,
                "acme",
                "seat-a",
                &api_keys::CreateApiKeyRequest {
                    name: "seat-a-manager".into(),
                    seat: Some("seat-a".into()),
                    scopes: Some(vec!["keys:manage".into(), "verify:read".into()]),
                    environment: Some("test".into()),
                    expires_in_days: Some(30),
                    expires_at: None,
                },
            )
            .await
            .unwrap();

        let state = AppState {
            pool: None,
            platform: None,
            caller_auth: None,
            tenant_rosters: None,
            wormgraph: Arc::new(WormGraph::new()),
            cloud: CloudState {
                oidc: Some(oidc.clone()),
                kms_keyring: Some(keyring),
                caller_token_signing_seed: Some(cloud::OperatorSigningSeed::from_bytes(kms_seed)),
                revocations: Some(Arc::new(arkhe_platform::RevocationList::new())),
                api_keys,
                ..CloudState::default()
            },
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router_with(state)).await.unwrap();
        });

        let op_claims = arkhe_platform::OidcClaims {
            iss: oidc.issuer.clone(),
            aud: oidc.audience.clone(),
            sub: "op-admin".into(),
            jti: "jti-op-guard".into(),
            iat: now - 10,
            nbf: Some(now - 10),
            exp: now + 600,
            tenant: "acme".into(),
            seat: "seat-a".into(),
            roles: vec!["operator".into()],
        };
        let dev_claims = arkhe_platform::OidcClaims {
            sub: "dev-non-op".into(),
            jti: "jti-dev-guard".into(),
            roles: vec!["developer".into()],
            ..op_claims.clone()
        };
        let op_bearer = format!(
            "Bearer {}",
            arkhe_platform::sign_oidc_jwt("idp-guard", &op_claims, idp_seed).unwrap()
        );
        let dev_bearer = format!(
            "Bearer {}",
            arkhe_platform::sign_oidc_jwt("idp-guard", &dev_claims, idp_seed).unwrap()
        );

        let verify_scopes = vec!["verify:read".to_string()];
        let verify_token = arkhe_platform::sign_caller_token_with_scopes(
            "seat-a",
            "verify-worker-token",
            now - 10,
            now + 600,
            "nonce-verify-only",
            &verify_scopes,
            kms_seed,
        )
        .unwrap();
        let verify_token_bearer = format!(
            "Bearer {}",
            arkhe_platform::encode_caller_token_bearer(&verify_token).unwrap()
        );
        let verify_key_bearer = format!("Bearer {}", verify_only_key.secret);
        let keys_manage_bearer = format!("Bearer {}", keys_manage_key.secret);

        let create_full_scope_payload = serde_json::to_vec(&json!({
            "name": "escalated-key",
            "seat": "seat-a",
            "scopes": ["verify:read", "billing:read", "keys:manage"],
            "environment": "test"
        }))
        .unwrap();
        let mint_billing_payload = serde_json::to_vec(&json!({
            "seat": "seat-a",
            "subject": "escalated-token",
            "scopes": ["billing:read"],
            "ttl_seconds": 600
        }))
        .unwrap();
        let revoke_payload = serde_json::to_vec(&json!({
            "token_id": "nonce-target",
            "expires_at": now + 600
        }))
        .unwrap();
        let rotate_path = format!("/v1/auth/keys/{}/rotate", verify_only_key.key.id);
        let delete_path = format!("/v1/auth/keys/{}", verify_only_key.key.id);

        // 1. verify:read-only API key and CallerToken receive 403 INSUFFICIENT_SCOPE
        //    on all key management endpoints, broader token minting, and revocation.
        for bearer in [&verify_key_bearer, &verify_token_bearer] {
            let (s_create, b_create) = raw_http_request(
                addr,
                "POST",
                "/v1/auth/keys",
                &[("Authorization", bearer)],
                &create_full_scope_payload,
            )
            .await;
            assert_eq!(s_create, 403, "{b_create}");
            assert!(b_create.contains("INSUFFICIENT_SCOPE"), "{b_create}");

            let (s_list, b_list) = raw_http_request(
                addr,
                "GET",
                "/v1/auth/keys",
                &[("Authorization", bearer)],
                b"",
            )
            .await;
            assert_eq!(s_list, 403, "{b_list}");
            assert!(b_list.contains("INSUFFICIENT_SCOPE"), "{b_list}");

            let (s_rot, b_rot) = raw_http_request(
                addr,
                "POST",
                &rotate_path,
                &[("Authorization", bearer)],
                b"{}",
            )
            .await;
            assert_eq!(s_rot, 403, "{b_rot}");
            assert!(b_rot.contains("INSUFFICIENT_SCOPE"), "{b_rot}");

            let (s_del, b_del) = raw_http_request(
                addr,
                "DELETE",
                &delete_path,
                &[("Authorization", bearer)],
                b"",
            )
            .await;
            assert_eq!(s_del, 403, "{b_del}");
            assert!(b_del.contains("INSUFFICIENT_SCOPE"), "{b_del}");

            let (s_mint, b_mint) = raw_http_request(
                addr,
                "POST",
                "/v1/auth/tokens",
                &[("Authorization", bearer)],
                &mint_billing_payload,
            )
            .await;
            assert_eq!(s_mint, 403, "{b_mint}");
            assert!(b_mint.contains("INSUFFICIENT_SCOPE"), "{b_mint}");

            let (s_rev, b_rev) = raw_http_request(
                addr,
                "POST",
                "/v1/auth/revoke",
                &[("Authorization", bearer)],
                &revoke_payload,
            )
            .await;
            assert_eq!(s_rev, 403, "{b_rev}");
            assert!(b_rev.contains("INSUFFICIENT_SCOPE"), "{b_rev}");
        }

        // 2. Non-operator OIDC caller (roles: ["developer"], scopes: []) is rejected on
        //    /v1/auth/keys and /v1/auth/revoke with 403 INSUFFICIENT_SCOPE.
        let (s_dev_keys, b_dev_keys) = raw_http_request(
            addr,
            "GET",
            "/v1/auth/keys",
            &[("Authorization", &dev_bearer)],
            b"",
        )
        .await;
        assert_eq!(s_dev_keys, 403, "{b_dev_keys}");
        assert!(b_dev_keys.contains("INSUFFICIENT_SCOPE"), "{b_dev_keys}");

        let (s_dev_rev, b_dev_rev) = raw_http_request(
            addr,
            "POST",
            "/v1/auth/revoke",
            &[("Authorization", &dev_bearer)],
            &revoke_payload,
        )
        .await;
        assert_eq!(s_dev_rev, 403, "{b_dev_rev}");
        assert!(b_dev_rev.contains("INSUFFICIENT_SCOPE"), "{b_dev_rev}");

        // 3. keys:manage non-operator caller cannot create an API key for another seat
        //    (403 SEAT_MISMATCH) or request scopes it does not hold (403 INSUFFICIENT_SCOPE).
        let cross_seat_payload = serde_json::to_vec(&json!({
            "name": "other-seat-key",
            "seat": "seat-b",
            "scopes": ["verify:read"],
            "environment": "test"
        }))
        .unwrap();
        let (s_seat, b_seat) = raw_http_request(
            addr,
            "POST",
            "/v1/auth/keys",
            &[("Authorization", &keys_manage_bearer)],
            &cross_seat_payload,
        )
        .await;
        assert_eq!(s_seat, 403, "{b_seat}");
        assert!(b_seat.contains("SEAT_MISMATCH"), "{b_seat}");

        let unheld_scope_payload = serde_json::to_vec(&json!({
            "name": "billing-key",
            "seat": "seat-a",
            "scopes": ["billing:read"],
            "environment": "test"
        }))
        .unwrap();
        let (s_scope, b_scope) = raw_http_request(
            addr,
            "POST",
            "/v1/auth/keys",
            &[("Authorization", &keys_manage_bearer)],
            &unheld_scope_payload,
        )
        .await;
        assert_eq!(s_scope, 403, "{b_scope}");
        assert!(b_scope.contains("INSUFFICIENT_SCOPE"), "{b_scope}");

        // 4. keys:manage non-operator caller CAN list keys and create a key for its own seat
        //    within its held scopes -> 200 / 201.
        let (s_km_list, b_km_list) = raw_http_request(
            addr,
            "GET",
            "/v1/auth/keys",
            &[("Authorization", &keys_manage_bearer)],
            b"",
        )
        .await;
        assert_eq!(s_km_list, 200, "{b_km_list}");

        let own_seat_payload = serde_json::to_vec(&json!({
            "name": "seat-a-child-key",
            "seat": "seat-a",
            "scopes": ["verify:read"],
            "environment": "test"
        }))
        .unwrap();
        let (s_km_create, b_km_create) = raw_http_request(
            addr,
            "POST",
            "/v1/auth/keys",
            &[("Authorization", &keys_manage_bearer)],
            &own_seat_payload,
        )
        .await;
        assert_eq!(s_km_create, 201, "{b_km_create}");

        // 5. OIDC operator CAN create keys for another seat with any valid scope and revoke tokens.
        let op_cross_seat_payload = serde_json::to_vec(&json!({
            "name": "op-seat-b-billing",
            "seat": "seat-b",
            "scopes": ["billing:read", "verify:read"],
            "environment": "test"
        }))
        .unwrap();
        let (s_op_create, b_op_create) = raw_http_request(
            addr,
            "POST",
            "/v1/auth/keys",
            &[("Authorization", &op_bearer)],
            &op_cross_seat_payload,
        )
        .await;
        assert_eq!(s_op_create, 201, "{b_op_create}");

        let (s_op_rev, b_op_rev) = raw_http_request(
            addr,
            "POST",
            "/v1/auth/revoke",
            &[("Authorization", &op_bearer)],
            &revoke_payload,
        )
        .await;
        assert_eq!(s_op_rev, 200, "{b_op_rev}");
    }

    #[tokio::test]
    async fn mounted_dynamic_billing_api_routes_serve_plans_account_checkout_and_portal() {
        struct MockStripeClient;
        impl StripeApiClient for MockStripeClient {
            fn create_customer<'a>(
                &'a self,
                tenant_id: &'a str,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<Output = anyhow::Result<billing_api::StripeCustomer>>
                        + Send
                        + 'a,
                >,
            > {
                let id = format!("cus_{tenant_id}");
                Box::pin(async move { Ok(billing_api::StripeCustomer { id }) })
            }

            fn create_checkout_session<'a>(
                &'a self,
                params: billing_api::CreateCheckoutParams,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<
                            Output = anyhow::Result<billing_api::StripeCheckoutSession>,
                        > + Send
                        + 'a,
                >,
            > {
                Box::pin(async move {
                    Ok(billing_api::StripeCheckoutSession {
                        id: format!("cs_{}_{}", params.tenant_id, params.plan_tier),
                        url: format!(
                            "https://checkout.stripe.com/c/pay/cs_{}_{}",
                            params.tenant_id, params.plan_tier
                        ),
                    })
                })
            }

            fn create_portal_session<'a>(
                &'a self,
                customer_id: &'a str,
                _return_url: &'a str,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<
                            Output = anyhow::Result<billing_api::StripePortalSession>,
                        > + Send
                        + 'a,
                >,
            > {
                let id = format!("bps_{customer_id}");
                let url = format!("https://billing.stripe.com/p/session/{customer_id}");
                Box::pin(async move { Ok(billing_api::StripePortalSession { id, url }) })
            }

            fn send_meter_event<'a>(
                &'a self,
                payload: &'a arkhe_platform::StripeUsagePayload,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<Output = Result<String, billing_api::StripeApiError>>
                        + Send
                        + 'a,
                >,
            > {
                let id = format!("mtr_{}", payload.identifier);
                Box::pin(async move { Ok(id) })
            }
        }

        let idp_seed = [0x42u8; 32];
        let idp_pub = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&idp_seed)
                .verifying_key()
                .to_bytes(),
        );
        let oidc = arkhe_platform::OidcConfig {
            schema: arkhe_platform::OIDC_CONFIG_SCHEMA.into(),
            issuer: "https://idp.arkhe.example".into(),
            audience: "arkhe-cloud".into(),
            clock_skew_seconds: 60,
            jwks: vec![arkhe_platform::JwkEd25519 {
                kid: "idp-billing".into(),
                public_key_hex: idp_pub,
                active: true,
            }],
        };

        let checkout_cfg = arkhe_platform::StripeCheckoutConfig {
            secret_key: "sk_test_mock".into(),
            api_base_url: "https://api.stripe.com".into(),
            allowed_redirect_origins: vec!["https://intra.arkhe.example".into()],
            starter_price_id: "price_starter_test".into(),
            pro_price_id: "price_pro_test".into(),
            enterprise_price_id: "price_enterprise_test".into(),
        };

        let state = AppState {
            cloud: CloudState {
                oidc: Some(oidc.clone()),
                stripe_checkout: Some(checkout_cfg),
                stripe_client: Some(Arc::new(MockStripeClient)),
                billing_ledger: Some(Arc::new(arkhe_platform::BillingLedger::new())),
                metrics: Arc::new(MetricsRegistry::default()),
                ..CloudState::default()
            },
            ..AppState::default()
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router_with(state)).await.unwrap();
        });

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let claims = arkhe_platform::OidcClaims {
            iss: oidc.issuer.clone(),
            aud: oidc.audience.clone(),
            sub: "svc-acme".into(),
            jti: "jti-billing-1".into(),
            iat: now - 10,
            nbf: Some(now - 10),
            exp: now + 600,
            tenant: "acme".into(),
            seat: "acme-prod".into(),
            roles: vec!["owner".into()],
        };
        let jwt = format!(
            "Bearer {}",
            arkhe_platform::sign_oidc_jwt("idp-billing", &claims, idp_seed).unwrap()
        );

        // 1. GET /v1/billing/plans returns dynamic catalog
        let (sp, tp) = raw_http_request(addr, "GET", "/v1/billing/plans", &[], b"").await;
        assert_eq!(sp, 200, "{tp}");
        assert!(tp.contains("\"starter\""), "{tp}");
        assert!(tp.contains("\"pro\""), "{tp}");

        // 2. GET /v1/billing/account before checkout returns 404
        let (sa0, ta0) = raw_http_request(
            addr,
            "GET",
            "/v1/billing/account",
            &[("Authorization", &jwt)],
            b"",
        )
        .await;
        assert_eq!(sa0, 404, "{ta0}");

        // 3. POST /v1/billing/checkout-sessions creates customer + checkout session
        let checkout_body = serde_json::to_vec(&json!({
            "plan_tier": "pro",
            "success_url": "https://intra.arkhe.example/faturamento?billing=success",
            "cancel_url": "https://intra.arkhe.example/faturamento?billing=canceled"
        }))
        .unwrap();
        let (sc, tc) = raw_http_request(
            addr,
            "POST",
            "/v1/billing/checkout-sessions",
            &[("Authorization", &jwt)],
            &checkout_body,
        )
        .await;
        assert_eq!(sc, 200, "{tc}");
        assert!(tc.contains("\"session_id\":\"cs_acme_pro\""), "{tc}");
        assert!(tc.contains("\"stripe_customer_id\":\"cus_acme\""), "{tc}");

        // 4. GET /v1/billing/account now returns persisted tenant billing account
        let (sa1, ta1) = raw_http_request(
            addr,
            "GET",
            "/v1/billing/account",
            &[("Authorization", &jwt)],
            b"",
        )
        .await;
        assert_eq!(sa1, 200, "{ta1}");
        assert!(ta1.contains("\"tenant_id\":\"acme\""), "{ta1}");
        assert!(ta1.contains("\"stripe_customer_id\":\"cus_acme\""), "{ta1}");

        // 5. POST /v1/billing/portal-sessions returns dynamic portal session URL
        let portal_body = serde_json::to_vec(&json!({
            "return_url": "https://intra.arkhe.example/faturamento"
        }))
        .unwrap();
        let (spo, tpo) = raw_http_request(
            addr,
            "POST",
            "/v1/billing/portal-sessions",
            &[("Authorization", &jwt)],
            &portal_body,
        )
        .await;
        assert_eq!(spo, 200, "{tpo}");
        assert!(
            tpo.contains("https://billing.stripe.com/p/session/cus_acme"),
            "{tpo}"
        );
    }

    #[test]
    fn advisory_lock_key_is_deterministic_and_distinct_per_tenant() {
        let k1 = billing_api::advisory_lock_key_for_tenant("acme");
        let k2 = billing_api::advisory_lock_key_for_tenant("acme");
        let k3 = billing_api::advisory_lock_key_for_tenant("beta");
        assert_eq!(k1, k2);
        assert_ne!(k1, k3);
    }

    #[tokio::test]
    async fn enforce_billing_status_permits_active_and_trialing_and_returns_402_otherwise() {
        let ledger = Arc::new(arkhe_platform::BillingLedger::new());
        for (tenant, status) in [
            ("tenant-active", "active"),
            ("tenant-trial", "trialing"),
            ("tenant-pastdue", "past_due"),
            ("tenant-unpaid", "unpaid"),
            ("tenant-canceled", "canceled"),
        ] {
            ledger
                .upsert_account(arkhe_platform::TenantBillingAccount {
                    tenant_id: tenant.to_string(),
                    stripe_customer_id: format!("cus_{tenant}"),
                    stripe_subscription_id: Some(format!("sub_{tenant}")),
                    plan_tier: "pro".to_string(),
                    status: status.to_string(),
                    updated_at: chrono::Utc::now(),
                })
                .unwrap();
        }

        let state = AppState {
            cloud: CloudState {
                billing_ledger: Some(ledger.clone()),
                enforce_billing_status: true,
                ..CloudState::default()
            },
            ..AppState::default()
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, router_with(state)).await;
        });

        let payload = serde_json::to_vec(&json!({
            "receipt": serde_json::from_str::<Value>(include_str!("../../../fixtures/gate0/admission.json")).unwrap(),
            "trust": serde_json::from_str::<Value>(include_str!("../../../fixtures/gate0/trust.json")).unwrap(),
            "expect_purpose": "gate0-lab"
        }))
        .unwrap();

        let (st_active, _) = raw_http_request(
            addr,
            "POST",
            "/v1/verify",
            &[
                ("X-Arkhe-Seat", "tenant-active"),
                ("Idempotency-Key", "idem-active-1"),
            ],
            &payload,
        )
        .await;
        assert_eq!(st_active, 200);

        let (st_trial, _) = raw_http_request(
            addr,
            "POST",
            "/v1/verify",
            &[
                ("X-Arkhe-Seat", "tenant-trial"),
                ("Idempotency-Key", "idem-trial-1"),
            ],
            &payload,
        )
        .await;
        assert_eq!(st_trial, 200);

        for (tenant, expected_code) in [
            ("tenant-pastdue", "BILLING_ACCOUNT_INACTIVE"),
            ("tenant-unpaid", "BILLING_ACCOUNT_INACTIVE"),
            ("tenant-canceled", "BILLING_ACCOUNT_INACTIVE"),
            ("tenant-missing", "BILLING_ACCOUNT_REQUIRED"),
        ] {
            let idem = format!("idem-{tenant}");
            let (st, body) = raw_http_request(
                addr,
                "POST",
                "/v1/verify",
                &[("X-Arkhe-Seat", tenant), ("Idempotency-Key", &idem)],
                &payload,
            )
            .await;
            assert_eq!(st, 402, "tenant={tenant} body={body}");
            assert!(body.contains(expected_code), "tenant={tenant} body={body}");
            assert!(
                body.contains("/v1/billing/portal-sessions"),
                "tenant={tenant} body={body}"
            );
        }
    }

    #[tokio::test]
    async fn scoped_caller_extractors_enforce_scopes_attenuation_and_seat_ownership() {
        let idp_seed = [0x51u8; 32];
        let idp_pub = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&idp_seed)
                .verifying_key()
                .to_bytes(),
        );
        let oidc = arkhe_platform::OidcConfig {
            schema: arkhe_platform::OIDC_CONFIG_SCHEMA.into(),
            issuer: "https://idp.arkhe.example".into(),
            audience: "arkhe-cloud".into(),
            clock_skew_seconds: 60,
            jwks: vec![arkhe_platform::JwkEd25519 {
                kid: "idp-scopes".into(),
                public_key_hex: idp_pub,
                active: true,
            }],
        };

        let kms_seed = [0x61u8; 32];
        let kms_pub = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&kms_seed)
                .verifying_key()
                .to_bytes(),
        );
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let keyring = arkhe_platform::KmsKeyRing {
            schema: arkhe_platform::KMS_KEYRING_SCHEMA.into(),
            custody_scope: "operator-auth-only".into(),
            keys: vec![arkhe_platform::KmsKeyVersion {
                kid: "kms-scopes-1".into(),
                kms_key_arn: "arn:aws:kms:us-east-1:111122223333:key/scopes-1".into(),
                public_key_hex: kms_pub,
                status: arkhe_platform::KmsKeyStatus::Active,
                created_at: now - 60,
                rotates_at: now + 43_200,
                expires_at: now + 86_400,
            }],
        };

        let api_keys = Arc::new(ApiKeyStore::new());
        let verify_only_key = api_keys
            .create(
                None,
                "tenant-a",
                "seat-a",
                &api_keys::CreateApiKeyRequest {
                    name: "verify-only".into(),
                    seat: Some("seat-a".into()),
                    scopes: Some(vec!["verify:read".into()]),
                    environment: Some("test".into()),
                    expires_in_days: None,
                    expires_at: None,
                },
            )
            .await
            .unwrap();
        let keys_only_key = api_keys
            .create(
                None,
                "tenant-a",
                "seat-a",
                &api_keys::CreateApiKeyRequest {
                    name: "keys-only".into(),
                    seat: Some("seat-a".into()),
                    scopes: Some(vec!["keys:manage".into()]),
                    environment: Some("test".into()),
                    expires_in_days: None,
                    expires_at: None,
                },
            )
            .await
            .unwrap();
        let keys_and_verify_key = api_keys
            .create(
                None,
                "tenant-a",
                "seat-a",
                &api_keys::CreateApiKeyRequest {
                    name: "keys-and-verify".into(),
                    seat: Some("seat-a".into()),
                    scopes: Some(vec!["keys:manage".into(), "verify:read".into()]),
                    environment: Some("test".into()),
                    expires_in_days: None,
                    expires_at: None,
                },
            )
            .await
            .unwrap();
        let billing_key = api_keys
            .create(
                None,
                "tenant-a",
                "seat-a",
                &api_keys::CreateApiKeyRequest {
                    name: "billing-read".into(),
                    seat: Some("seat-a".into()),
                    scopes: Some(vec!["billing:read".into()]),
                    environment: Some("test".into()),
                    expires_in_days: None,
                    expires_at: None,
                },
            )
            .await
            .unwrap();

        let state = AppState {
            cloud: CloudState {
                oidc: Some(oidc.clone()),
                kms_keyring: Some(keyring),
                caller_token_signing_seed: Some(OperatorSigningSeed::from_bytes(kms_seed)),
                api_keys: Arc::clone(&api_keys),
                billing_ledger: Some(Arc::new(arkhe_platform::BillingLedger::new())),
                stripe_billing: Some(arkhe_platform::StripeBillingConfig {
                    stripe_account_id: "acct_scope_test".into(),
                    meter_event_name: "arkhe_verify".into(),
                    webhook_secret: "whsec_scope_test".into(),
                    currency: "brl".into(),
                    unit_price_minor: 100,
                    webhook_tolerance_seconds: 300,
                    payment_links: BTreeMap::new(),
                    customer_portal_url: Some("https://billing.stripe.com/p/test".into()),
                }),
                metrics: Arc::new(MetricsRegistry::default()),
                ..CloudState::default()
            },
            ..AppState::default()
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, router_with(state)).await;
        });

        let verify_only_bearer = format!("Bearer {}", verify_only_key.secret);
        let keys_only_bearer = format!("Bearer {}", keys_only_key.secret);
        let keys_and_verify_bearer = format!("Bearer {}", keys_and_verify_key.secret);
        let billing_bearer = format!("Bearer {}", billing_key.secret);

        let verify_token = arkhe_platform::sign_caller_token_with_scopes(
            "seat-a",
            "svc-verify",
            now - 10,
            now + 600,
            "nonce-verify-only",
            &["verify:read".to_string()],
            kms_seed,
        )
        .unwrap();
        let verify_token_bearer = format!(
            "Bearer {}",
            arkhe_platform::encode_caller_token_bearer(&verify_token).unwrap()
        );

        let operator_claims = arkhe_platform::OidcClaims {
            iss: oidc.issuer.clone(),
            aud: oidc.audience.clone(),
            sub: "svc-operator".into(),
            jti: "jti-op-1".into(),
            iat: now - 10,
            nbf: Some(now - 10),
            exp: now + 600,
            tenant: "tenant-a".into(),
            seat: "seat-a".into(),
            roles: vec!["operator".into()],
        };
        let operator_bearer = format!(
            "Bearer {}",
            arkhe_platform::sign_oidc_jwt("idp-scopes", &operator_claims, idp_seed).unwrap()
        );

        let viewer_claims = arkhe_platform::OidcClaims {
            sub: "svc-viewer".into(),
            jti: "jti-viewer-1".into(),
            roles: vec!["viewer".into()],
            ..operator_claims.clone()
        };
        let viewer_bearer = format!(
            "Bearer {}",
            arkhe_platform::sign_oidc_jwt("idp-scopes", &viewer_claims, idp_seed).unwrap()
        );

        let incoming_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

        // 1. All /v1/auth/keys* endpoints reject verify:read-only API keys and CallerTokens
        // with HTTP 403 INSUFFICIENT_SCOPE and preserve traceparent.
        let create_body = serde_json::to_vec(&json!({
            "name": "should-fail",
            "scopes": ["verify:read"]
        }))
        .unwrap();
        let rotate_path = format!("/v1/auth/keys/{}/rotate", verify_only_key.key.id);
        let revoke_path = format!("/v1/auth/keys/{}", verify_only_key.key.id);

        for cred in [&verify_only_bearer, &verify_token_bearer] {
            for (method, path, body) in [
                ("POST", "/v1/auth/keys", create_body.as_slice()),
                ("GET", "/v1/auth/keys", b"".as_slice()),
                ("POST", rotate_path.as_str(), b"{}".as_slice()),
                ("DELETE", revoke_path.as_str(), b"".as_slice()),
            ] {
                let (status, raw) = raw_http_request(
                    addr,
                    method,
                    path,
                    &[("Authorization", cred), ("traceparent", incoming_tp)],
                    body,
                )
                .await;
                assert_eq!(status, 403, "{method} {path}: {raw}");
                assert!(raw.contains("INSUFFICIENT_SCOPE"), "{method} {path}: {raw}");
                assert!(
                    raw.to_ascii_lowercase().contains("traceparent:"),
                    "{method} {path} missing traceparent: {raw}"
                );
            }
        }

        // 2. POST /v1/auth/keys enforces requested_scopes ⊆ caller.scopes.
        // 2a. keys:manage-only key requesting default scope (verify:read) -> 403 INSUFFICIENT_SCOPE.
        let default_scope_body = serde_json::to_vec(&json!({
            "name": "default-scope-escalation"
        }))
        .unwrap();
        let (st, raw) = raw_http_request(
            addr,
            "POST",
            "/v1/auth/keys",
            &[
                ("Authorization", &keys_only_bearer),
                ("traceparent", incoming_tp),
            ],
            &default_scope_body,
        )
        .await;
        assert_eq!(st, 403, "{raw}");
        assert!(raw.contains("INSUFFICIENT_SCOPE"), "{raw}");
        assert!(raw.to_ascii_lowercase().contains("traceparent:"), "{raw}");

        // 2b. keys:manage + verify:read key requesting billing:read -> 403 INSUFFICIENT_SCOPE.
        let escalate_billing_body = serde_json::to_vec(&json!({
            "name": "billing-escalation",
            "scopes": ["billing:read"]
        }))
        .unwrap();
        let (st, raw) = raw_http_request(
            addr,
            "POST",
            "/v1/auth/keys",
            &[
                ("Authorization", &keys_and_verify_bearer),
                ("traceparent", incoming_tp),
            ],
            &escalate_billing_body,
        )
        .await;
        assert_eq!(st, 403, "{raw}");
        assert!(raw.contains("INSUFFICIENT_SCOPE"), "{raw}");

        // 3. POST /v1/auth/keys enforces non-operator seat ownership -> 403 SEAT_MISMATCH.
        let cross_seat_key_body = serde_json::to_vec(&json!({
            "name": "cross-seat-key",
            "seat": "seat-b",
            "scopes": ["verify:read"]
        }))
        .unwrap();
        for (non_op_cred, expected_code) in [
            (&keys_and_verify_bearer, "SEAT_MISMATCH"),
            (&viewer_bearer, "INSUFFICIENT_SCOPE"),
        ] {
            let (st, raw) = raw_http_request(
                addr,
                "POST",
                "/v1/auth/keys",
                &[("Authorization", non_op_cred), ("traceparent", incoming_tp)],
                &cross_seat_key_body,
            )
            .await;
            assert_eq!(st, 403, "{raw}");
            assert!(raw.contains(expected_code), "{raw}");
            assert!(raw.to_ascii_lowercase().contains("traceparent:"), "{raw}");
        }

        // 3b. Same-seat subset key creation succeeds -> 201 Created.
        let valid_subset_key_body = serde_json::to_vec(&json!({
            "name": "valid-subset-key",
            "seat": "seat-a",
            "scopes": ["verify:read"]
        }))
        .unwrap();
        let (st, raw) = raw_http_request(
            addr,
            "POST",
            "/v1/auth/keys",
            &[("Authorization", &keys_and_verify_bearer)],
            &valid_subset_key_body,
        )
        .await;
        assert_eq!(st, 201, "{raw}");

        // 3c. OIDC operator (empty scopes, operator role) can create cross-seat key with any allowed scope.
        let op_cross_seat_key_body = serde_json::to_vec(&json!({
            "name": "op-cross-seat-key",
            "seat": "seat-b",
            "scopes": ["billing:read"]
        }))
        .unwrap();
        let (st, raw) = raw_http_request(
            addr,
            "POST",
            "/v1/auth/keys",
            &[("Authorization", &operator_bearer)],
            &op_cross_seat_key_body,
        )
        .await;
        assert_eq!(st, 201, "{raw}");

        // 4. POST /v1/auth/tokens enforces scope attenuation and non-operator seat ownership.
        let escalate_token_body = serde_json::to_vec(&json!({
            "seat": "seat-a",
            "subject": "escalated-agent",
            "scopes": ["billing:read"],
            "ttl_seconds": 600
        }))
        .unwrap();
        for cred in [&verify_only_bearer, &verify_token_bearer] {
            let (st, raw) = raw_http_request(
                addr,
                "POST",
                "/v1/auth/tokens",
                &[("Authorization", cred), ("traceparent", incoming_tp)],
                &escalate_token_body,
            )
            .await;
            assert_eq!(st, 403, "{raw}");
            assert!(raw.contains("INSUFFICIENT_SCOPE"), "{raw}");
            assert!(raw.to_ascii_lowercase().contains("traceparent:"), "{raw}");
        }

        let cross_seat_token_body = serde_json::to_vec(&json!({
            "seat": "seat-b",
            "subject": "cross-seat-agent",
            "scopes": ["verify:read"],
            "ttl_seconds": 600
        }))
        .unwrap();
        let (st, raw) = raw_http_request(
            addr,
            "POST",
            "/v1/auth/tokens",
            &[
                ("Authorization", &verify_only_bearer),
                ("traceparent", incoming_tp),
            ],
            &cross_seat_token_body,
        )
        .await;
        assert_eq!(st, 403, "{raw}");
        assert!(raw.contains("SEAT_MISMATCH"), "{raw}");
        assert!(raw.to_ascii_lowercase().contains("traceparent:"), "{raw}");

        // Valid same-seat subset token mint succeeds.
        let valid_token_body = serde_json::to_vec(&json!({
            "seat": "seat-a",
            "subject": "same-seat-agent",
            "scopes": ["verify:read"],
            "ttl_seconds": 600
        }))
        .unwrap();
        let (st, raw) = raw_http_request(
            addr,
            "POST",
            "/v1/auth/tokens",
            &[("Authorization", &verify_only_bearer)],
            &valid_token_body,
        )
        .await;
        assert_eq!(st, 201, "{raw}");

        // OIDC operator can mint cross-seat billing:read token.
        let op_token_body = serde_json::to_vec(&json!({
            "seat": "seat-b",
            "subject": "op-billing-agent",
            "scopes": ["billing:read"],
            "ttl_seconds": 600
        }))
        .unwrap();
        let (st, raw) = raw_http_request(
            addr,
            "POST",
            "/v1/auth/tokens",
            &[("Authorization", &operator_bearer)],
            &op_token_body,
        )
        .await;
        assert_eq!(st, 201, "{raw}");

        // 5. Read-only billing routes enforce ScopedCaller<BillingRead>, and mutating
        // billing routes enforce ScopedCaller<BillingManage>.
        let checkout_body = serde_json::to_vec(&json!({
            "plan_tier": "pro",
            "success_url": "https://intra.arkhe.example/ok",
            "cancel_url": "https://intra.arkhe.example/cancel"
        }))
        .unwrap();
        let portal_body = serde_json::to_vec(&json!({
            "return_url": "https://intra.arkhe.example/billing"
        }))
        .unwrap();
        for (method, path, body) in [
            ("GET", "/v1/billing/account", b"".as_slice()),
            ("GET", "/v1/billing/usage", b"".as_slice()),
            ("GET", "/v1/billing/invoices", b"".as_slice()),
            (
                "POST",
                "/v1/billing/checkout-sessions",
                checkout_body.as_slice(),
            ),
            (
                "POST",
                "/v1/billing/portal-sessions",
                portal_body.as_slice(),
            ),
            ("GET", "/v1/billing/portal", b"".as_slice()),
        ] {
            let (st, raw) = raw_http_request(
                addr,
                method,
                path,
                &[
                    ("Authorization", &verify_only_bearer),
                    ("traceparent", incoming_tp),
                ],
                body,
            )
            .await;
            assert_eq!(st, 403, "{method} {path}: {raw}");
            assert!(raw.contains("INSUFFICIENT_SCOPE"), "{method} {path}: {raw}");
            assert!(
                raw.to_ascii_lowercase().contains("traceparent:"),
                "{method} {path} missing traceparent: {raw}"
            );
        }

        // Billing key with billing:read passes the extractor on /v1/billing/portal -> 200 OK,
        // but is rejected with 403 INSUFFICIENT_SCOPE on mutating checkout/portal endpoints.
        let (st, raw) = raw_http_request(
            addr,
            "GET",
            "/v1/billing/portal",
            &[("Authorization", &billing_bearer)],
            b"",
        )
        .await;
        assert_eq!(st, 200, "{raw}");

        for (method, path, body) in [
            (
                "POST",
                "/v1/billing/checkout-sessions",
                checkout_body.as_slice(),
            ),
            (
                "POST",
                "/v1/billing/portal-sessions",
                portal_body.as_slice(),
            ),
        ] {
            let (st, raw) = raw_http_request(
                addr,
                method,
                path,
                &[
                    ("Authorization", &billing_bearer),
                    ("traceparent", incoming_tp),
                ],
                body,
            )
            .await;
            assert_eq!(st, 403, "{method} {path}: {raw}");
            assert!(raw.contains("INSUFFICIENT_SCOPE"), "{method} {path}: {raw}");
            assert!(
                raw.to_ascii_lowercase().contains("traceparent:"),
                "{method} {path} missing traceparent: {raw}"
            );
        }
    }

    #[tokio::test]
    async fn mutating_billing_endpoints_enforce_billing_manage_scope_and_operator_oidc() {
        struct MockStripeClient;
        impl billing_api::StripeApiClient for MockStripeClient {
            fn create_customer<'a>(
                &'a self,
                tenant_id: &'a str,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<Output = anyhow::Result<billing_api::StripeCustomer>>
                        + Send
                        + 'a,
                >,
            > {
                let id = format!("cus_{tenant_id}");
                Box::pin(async move { Ok(billing_api::StripeCustomer { id }) })
            }

            fn create_checkout_session<'a>(
                &'a self,
                params: billing_api::CreateCheckoutParams,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<
                            Output = anyhow::Result<billing_api::StripeCheckoutSession>,
                        > + Send
                        + 'a,
                >,
            > {
                Box::pin(async move {
                    Ok(billing_api::StripeCheckoutSession {
                        id: format!("cs_{}_{}", params.tenant_id, params.plan_tier),
                        url: format!(
                            "https://checkout.stripe.com/c/pay/{}_{}",
                            params.tenant_id, params.plan_tier
                        ),
                    })
                })
            }

            fn create_portal_session<'a>(
                &'a self,
                customer_id: &'a str,
                _return_url: &'a str,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<
                            Output = anyhow::Result<billing_api::StripePortalSession>,
                        > + Send
                        + 'a,
                >,
            > {
                let id = format!("bps_{customer_id}");
                let url = format!("https://billing.stripe.com/p/session/{customer_id}");
                Box::pin(async move { Ok(billing_api::StripePortalSession { id, url }) })
            }

            fn send_meter_event<'a>(
                &'a self,
                payload: &'a arkhe_platform::StripeUsagePayload,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<Output = Result<String, billing_api::StripeApiError>>
                        + Send
                        + 'a,
                >,
            > {
                let id = format!("mtr_{}", payload.identifier);
                Box::pin(async move { Ok(id) })
            }
        }

        let idp_seed = [0x61u8; 32];
        let idp_sk = ed25519_dalek::SigningKey::from_bytes(&idp_seed);
        let idp_pk_hex = hex::encode(idp_sk.verifying_key().to_bytes());
        let oidc = arkhe_platform::OidcConfig {
            schema: arkhe_platform::OIDC_CONFIG_SCHEMA.into(),
            issuer: "https://idp.arkhe.example".into(),
            audience: "arkhe-provenance-mcp".into(),
            jwks: vec![arkhe_platform::JwkEd25519 {
                kid: "idp-billing-manage".into(),
                public_key_hex: idp_pk_hex,
                active: true,
            }],
            clock_skew_seconds: 60,
        };

        let kms_seed = [0x62u8; 32];
        let kms_sk = ed25519_dalek::SigningKey::from_bytes(&kms_seed);
        let kms_pk_hex = hex::encode(kms_sk.verifying_key().to_bytes());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let keyring = arkhe_platform::KmsKeyRing {
            schema: arkhe_platform::KMS_KEYRING_SCHEMA.into(),
            custody_scope: "operator-auth-only".into(),
            keys: vec![arkhe_platform::KmsKeyVersion {
                kid: "kms-billing-manage".into(),
                kms_key_arn: "arn:aws:kms:us-east-1:111122223333:key/billing-manage-1".into(),
                public_key_hex: kms_pk_hex,
                status: arkhe_platform::KmsKeyStatus::Active,
                created_at: now - 60,
                rotates_at: now + 43_200,
                expires_at: now + 86_400,
            }],
        };

        let api_keys = Arc::new(api_keys::ApiKeyStore::new());
        let billing_read_key = api_keys
            .create(
                None,
                "tenant-billing",
                "seat-billing",
                &api_keys::CreateApiKeyRequest {
                    name: "billing-read-only".into(),
                    seat: Some("seat-billing".into()),
                    scopes: Some(vec!["billing:read".into()]),
                    environment: Some("test".into()),
                    expires_in_days: None,
                    expires_at: None,
                },
            )
            .await
            .unwrap();
        let billing_manage_key = api_keys
            .create(
                None,
                "tenant-billing",
                "seat-billing",
                &api_keys::CreateApiKeyRequest {
                    name: "billing-manage".into(),
                    seat: Some("seat-billing".into()),
                    scopes: Some(vec!["billing:manage".into()]),
                    environment: Some("test".into()),
                    expires_in_days: None,
                    expires_at: None,
                },
            )
            .await
            .unwrap();
        let keys_and_billing_read_key = api_keys
            .create(
                None,
                "tenant-billing",
                "seat-billing",
                &api_keys::CreateApiKeyRequest {
                    name: "keys-and-billing-read".into(),
                    seat: Some("seat-billing".into()),
                    scopes: Some(vec!["keys:manage".into(), "billing:read".into()]),
                    environment: Some("test".into()),
                    expires_in_days: None,
                    expires_at: None,
                },
            )
            .await
            .unwrap();

        let checkout_cfg = arkhe_platform::StripeCheckoutConfig {
            secret_key: "sk_test_mock_only".into(),
            api_base_url: "https://api.stripe.com".into(),
            starter_price_id: "price_starter".into(),
            pro_price_id: "price_pro".into(),
            enterprise_price_id: "price_enterprise".into(),
            allowed_redirect_origins: vec!["https://intra.arkhe.example".into()],
        };
        let state = AppState {
            cloud: CloudState {
                oidc: Some(oidc.clone()),
                kms_keyring: Some(keyring),
                caller_token_signing_seed: Some(OperatorSigningSeed::from_bytes(kms_seed)),
                api_keys: Arc::clone(&api_keys),
                billing_ledger: Some(Arc::new(arkhe_platform::BillingLedger::new())),
                stripe_billing: Some(arkhe_platform::StripeBillingConfig {
                    stripe_account_id: "acct_billing_manage".into(),
                    meter_event_name: "arkhe_verify".into(),
                    webhook_secret: "whsec_billing_manage".into(),
                    currency: "brl".into(),
                    unit_price_minor: 100,
                    webhook_tolerance_seconds: 300,
                    payment_links: BTreeMap::new(),
                    customer_portal_url: Some("https://billing.stripe.com/p/static".into()),
                }),
                stripe_checkout: Some(checkout_cfg),
                stripe_client: Some(Arc::new(MockStripeClient)),
                alert_email_relay_url: Some("https://relay.arkhe.example/alerts".into()),
                metrics: Arc::new(MetricsRegistry::default()),
                ..CloudState::default()
            },
            ..AppState::default()
        };

        let alerts_router = Router::new()
            .route(
                "/v1/billing/alerts",
                get(billing_api::billing_get_alerts_http).put(billing_api::billing_put_alerts_http),
            )
            .layer(axum::middleware::from_fn(cloud::http_trace_middleware))
            .with_state(state.clone());
        let app = router_with(state).merge(alerts_router);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let billing_read_key_bearer = format!("Bearer {}", billing_read_key.secret);
        let billing_manage_key_bearer = format!("Bearer {}", billing_manage_key.secret);
        let keys_and_billing_read_bearer = format!("Bearer {}", keys_and_billing_read_key.secret);

        let billing_read_token = arkhe_platform::sign_caller_token_with_scopes(
            "seat-billing",
            "svc-billing-read",
            now - 10,
            now + 600,
            "nonce-billing-read-only",
            &["billing:read".to_string()],
            kms_seed,
        )
        .unwrap();
        let billing_read_token_bearer = format!(
            "Bearer {}",
            arkhe_platform::encode_caller_token_bearer(&billing_read_token).unwrap()
        );

        let member_claims = arkhe_platform::OidcClaims {
            iss: oidc.issuer.clone(),
            aud: oidc.audience.clone(),
            sub: "user-member".into(),
            jti: "jti-member-1".into(),
            iat: now - 10,
            nbf: Some(now - 10),
            exp: now + 600,
            tenant: "tenant-billing".into(),
            seat: "seat-billing".into(),
            roles: vec!["member".into()],
        };
        let member_jwt_bearer = format!(
            "Bearer {}",
            arkhe_platform::sign_oidc_jwt("idp-billing-manage", &member_claims, idp_seed).unwrap()
        );

        let owner_claims = arkhe_platform::OidcClaims {
            sub: "user-owner".into(),
            jti: "jti-owner-1".into(),
            roles: vec!["owner".into()],
            ..member_claims.clone()
        };
        let owner_jwt_bearer = format!(
            "Bearer {}",
            arkhe_platform::sign_oidc_jwt("idp-billing-manage", &owner_claims, idp_seed).unwrap()
        );

        let incoming_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let checkout_body = serde_json::to_vec(&json!({
            "plan_tier": "pro",
            "success_url": "https://intra.arkhe.example/ok",
            "cancel_url": "https://intra.arkhe.example/cancel"
        }))
        .unwrap();
        let portal_body = serde_json::to_vec(&json!({
            "return_url": "https://intra.arkhe.example/billing"
        }))
        .unwrap();
        let alerts_body = serde_json::to_vec(&json!({
            "thresholds": [
                {
                    "threshold_percent": 80,
                    "enabled": true,
                    "channel": "email",
                    "destination": "financeiro@arkhe.example"
                }
            ]
        }))
        .unwrap();

        // 1. Read-only billing:read API key, billing:read CallerToken, and non-operator
        // OIDC JWT (`roles: ["member"]`) are rejected with HTTP 403 INSUFFICIENT_SCOPE
        // on all three mutating billing endpoints.
        for (label, cred) in [
            ("billing:read API key", &billing_read_key_bearer),
            ("billing:read CallerToken", &billing_read_token_bearer),
            ("member OIDC JWT", &member_jwt_bearer),
        ] {
            for (method, path, body) in [
                (
                    "POST",
                    "/v1/billing/checkout-sessions",
                    checkout_body.as_slice(),
                ),
                (
                    "POST",
                    "/v1/billing/portal-sessions",
                    portal_body.as_slice(),
                ),
                ("PUT", "/v1/billing/alerts", alerts_body.as_slice()),
            ] {
                let (st, raw) = raw_http_request(
                    addr,
                    method,
                    path,
                    &[("Authorization", cred), ("traceparent", incoming_tp)],
                    body,
                )
                .await;
                assert_eq!(st, 403, "{label} on {method} {path}: {raw}");
                assert!(
                    raw.contains("INSUFFICIENT_SCOPE"),
                    "{label} on {method} {path}: {raw}"
                );
                assert!(
                    raw.to_ascii_lowercase().contains("traceparent:"),
                    "{label} on {method} {path} missing traceparent: {raw}"
                );
            }

            // Read-only billing routes remain accessible for all three credentials.
            for path in ["/v1/billing/portal", "/v1/billing/alerts"] {
                let (st, raw) =
                    raw_http_request(addr, "GET", path, &[("Authorization", cred)], b"").await;
                assert_eq!(st, 200, "{label} on GET {path}: {raw}");
            }
        }

        // 2. Scope attenuation: keys:manage + billing:read API key cannot mint a
        // billing:manage API key without already holding billing:manage.
        let mint_manage_body = serde_json::to_vec(&json!({
            "name": "escalated-billing-manage",
            "seat": "seat-billing",
            "scopes": ["billing:manage"]
        }))
        .unwrap();
        let (st, raw) = raw_http_request(
            addr,
            "POST",
            "/v1/auth/keys",
            &[
                ("Authorization", &keys_and_billing_read_bearer),
                ("traceparent", incoming_tp),
            ],
            &mint_manage_body,
        )
        .await;
        assert_eq!(st, 403, "scope attenuation failed: {raw}");
        assert!(raw.contains("INSUFFICIENT_SCOPE"), "{raw}");

        // 3. Owner OIDC JWT and billing:manage API key succeed on all three mutating
        // billing endpoints (checkout creates the billing account, then portal & alerts succeed).
        for (label, cred) in [
            ("owner OIDC JWT", &owner_jwt_bearer),
            ("billing:manage API key", &billing_manage_key_bearer),
        ] {
            let (st, raw) = raw_http_request(
                addr,
                "POST",
                "/v1/billing/checkout-sessions",
                &[("Authorization", cred)],
                &checkout_body,
            )
            .await;
            assert_eq!(st, 200, "{label} checkout failed: {raw}");
            assert!(raw.contains("checkout.stripe.com"), "{label}: {raw}");

            let (st, raw) = raw_http_request(
                addr,
                "POST",
                "/v1/billing/portal-sessions",
                &[("Authorization", cred)],
                &portal_body,
            )
            .await;
            assert_eq!(st, 200, "{label} portal session failed: {raw}");
            assert!(raw.contains("billing.stripe.com"), "{label}: {raw}");

            let (st, raw) = raw_http_request(
                addr,
                "PUT",
                "/v1/billing/alerts",
                &[("Authorization", cred)],
                &alerts_body,
            )
            .await;
            assert_eq!(st, 200, "{label} put alerts failed: {raw}");
            assert!(raw.contains("financeiro@arkhe.example"), "{label}: {raw}");
        }
    }

    #[tokio::test]
    async fn billing_mutations_require_operator_oidc_session_only() {
        struct MockStripeClient;
        impl StripeApiClient for MockStripeClient {
            fn create_customer<'a>(
                &'a self,
                tenant_id: &'a str,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<Output = anyhow::Result<billing_api::StripeCustomer>>
                        + Send
                        + 'a,
                >,
            > {
                let id = format!("cus_{tenant_id}");
                Box::pin(async move { Ok(billing_api::StripeCustomer { id }) })
            }

            fn create_checkout_session<'a>(
                &'a self,
                params: billing_api::CreateCheckoutParams,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<
                            Output = anyhow::Result<billing_api::StripeCheckoutSession>,
                        > + Send
                        + 'a,
                >,
            > {
                Box::pin(async move {
                    Ok(billing_api::StripeCheckoutSession {
                        id: format!("cs_{}_{}", params.tenant_id, params.plan_tier),
                        url: format!(
                            "https://checkout.stripe.com/c/pay/cs_{}_{}",
                            params.tenant_id, params.plan_tier
                        ),
                    })
                })
            }

            fn create_portal_session<'a>(
                &'a self,
                customer_id: &'a str,
                _return_url: &'a str,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<
                            Output = anyhow::Result<billing_api::StripePortalSession>,
                        > + Send
                        + 'a,
                >,
            > {
                let id = format!("bps_{customer_id}");
                let url = format!("https://billing.stripe.com/p/session/{customer_id}");
                Box::pin(async move { Ok(billing_api::StripePortalSession { id, url }) })
            }

            fn send_meter_event<'a>(
                &'a self,
                payload: &'a arkhe_platform::StripeUsagePayload,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<Output = Result<String, billing_api::StripeApiError>>
                        + Send
                        + 'a,
                >,
            > {
                let id = format!("mtr_{}", payload.identifier);
                Box::pin(async move { Ok(id) })
            }
        }

        let idp_seed = [0x73u8; 32];
        let idp_pub = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&idp_seed)
                .verifying_key()
                .to_bytes(),
        );
        let oidc = arkhe_platform::OidcConfig {
            schema: arkhe_platform::OIDC_CONFIG_SCHEMA.into(),
            issuer: "https://idp.arkhe.example".into(),
            audience: "arkhe-cloud".into(),
            clock_skew_seconds: 60,
            jwks: vec![arkhe_platform::JwkEd25519 {
                kid: "idp-billing-mut".into(),
                public_key_hex: idp_pub,
                active: true,
            }],
        };

        let kms_seed = [0x74u8; 32];
        let kms_pub = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&kms_seed)
                .verifying_key()
                .to_bytes(),
        );
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let keyring = arkhe_platform::KmsKeyRing {
            schema: arkhe_platform::KMS_KEYRING_SCHEMA.into(),
            custody_scope: "operator-auth-only".into(),
            keys: vec![arkhe_platform::KmsKeyVersion {
                kid: "kms-billing-mut-1".into(),
                kms_key_arn: "arn:aws:kms:us-east-1:111122223333:key/billing-mut-1".into(),
                public_key_hex: kms_pub,
                status: arkhe_platform::KmsKeyStatus::Active,
                created_at: now - 60,
                rotates_at: now + 43_200,
                expires_at: now + 86_400,
            }],
        };

        let api_keys = Arc::new(ApiKeyStore::new());
        let billing_key = api_keys
            .create(
                None,
                "tenant-a",
                "seat-a",
                &api_keys::CreateApiKeyRequest {
                    name: "billing-read-key".into(),
                    seat: Some("seat-a".into()),
                    scopes: Some(vec!["billing:read".into()]),
                    environment: Some("test".into()),
                    expires_in_days: None,
                    expires_at: None,
                },
            )
            .await
            .unwrap();
        let keys_manage_key = api_keys
            .create(
                None,
                "tenant-a",
                "seat-a",
                &api_keys::CreateApiKeyRequest {
                    name: "keys-manage-key".into(),
                    seat: Some("seat-a".into()),
                    scopes: Some(vec!["keys:manage".into()]),
                    environment: Some("test".into()),
                    expires_in_days: None,
                    expires_at: None,
                },
            )
            .await
            .unwrap();
        let billing_and_keys_key = api_keys
            .create(
                None,
                "tenant-a",
                "seat-a",
                &api_keys::CreateApiKeyRequest {
                    name: "billing-and-keys-key".into(),
                    seat: Some("seat-a".into()),
                    scopes: Some(vec!["billing:read".into(), "keys:manage".into()]),
                    environment: Some("test".into()),
                    expires_in_days: None,
                    expires_at: None,
                },
            )
            .await
            .unwrap();

        let billing_token = arkhe_platform::sign_caller_token_with_scopes(
            "seat-a",
            "billing-agent",
            now - 10,
            now + 600,
            "nonce-billing-mut-1",
            &["billing:read".to_string()],
            kms_seed,
        )
        .unwrap();
        let full_caller_token = arkhe_platform::sign_caller_token_with_scopes(
            "seat-a",
            "full-agent",
            now - 10,
            now + 600,
            "nonce-billing-mut-2",
            &["verify:read".to_string(), "billing:read".to_string()],
            kms_seed,
        )
        .unwrap();

        let make_oidc = |sub: &str, jti: &str, roles: Vec<&str>| -> String {
            let claims = arkhe_platform::OidcClaims {
                iss: oidc.issuer.clone(),
                aud: oidc.audience.clone(),
                sub: sub.into(),
                jti: jti.into(),
                iat: now - 10,
                nbf: Some(now - 10),
                exp: now + 600,
                tenant: "tenant-a".into(),
                seat: "seat-a".into(),
                roles: roles.into_iter().map(str::to_string).collect(),
            };
            format!(
                "Bearer {}",
                arkhe_platform::sign_oidc_jwt("idp-billing-mut", &claims, idp_seed).unwrap()
            )
        };

        let billing_key_bearer = format!("Bearer {}", billing_key.secret);
        let keys_manage_bearer = format!("Bearer {}", keys_manage_key.secret);
        let billing_and_keys_bearer = format!("Bearer {}", billing_and_keys_key.secret);
        let billing_token_bearer = format!(
            "Bearer {}",
            arkhe_platform::encode_caller_token_bearer(&billing_token).unwrap()
        );
        let full_token_bearer = format!(
            "Bearer {}",
            arkhe_platform::encode_caller_token_bearer(&full_caller_token).unwrap()
        );
        let viewer_oidc = make_oidc("user-viewer", "jti-bm-viewer", vec!["viewer"]);
        let roleless_oidc = make_oidc("user-roleless", "jti-bm-roleless", vec![]);
        let owner_oidc = make_oidc("user-owner", "jti-bm-owner", vec!["owner"]);
        let admin_oidc = make_oidc("user-admin", "jti-bm-admin", vec!["admin"]);
        let operator_oidc = make_oidc("user-operator", "jti-bm-operator", vec!["operator"]);

        let checkout_cfg = arkhe_platform::StripeCheckoutConfig {
            api_base_url: "https://api.stripe.com".into(),
            secret_key: "sk_test_mock".into(),
            allowed_redirect_origins: vec!["https://intra.arkhe.example".into()],
            starter_price_id: "price_starter".into(),
            pro_price_id: "price_pro".into(),
            enterprise_price_id: "price_enterprise".into(),
        };
        let ledger = Arc::new(arkhe_platform::BillingLedger::new());
        let state = AppState {
            pool: None,
            platform: None,
            caller_auth: None,
            tenant_rosters: None,
            wormgraph: Arc::new(arkhe_wormgraph::WormGraph::new()),
            cloud: CloudState {
                oidc: Some(oidc),
                kms_keyring: Some(keyring),
                api_keys,
                stripe_billing: Some(arkhe_platform::StripeBillingConfig {
                    stripe_account_id: "acct_mut_test".into(),
                    meter_event_name: "arkhe_verify".into(),
                    webhook_secret: "whsec_mut_test".into(),
                    currency: "brl".into(),
                    unit_price_minor: 100,
                    webhook_tolerance_seconds: 300,
                    payment_links: BTreeMap::new(),
                    customer_portal_url: Some("https://billing.stripe.com/p/test".into()),
                }),
                stripe_checkout: Some(checkout_cfg),
                stripe_client: Some(Arc::new(MockStripeClient)),
                alert_email_relay_url: Some("https://relay.arkhe.example/alerts".into()),
                billing_ledger: Some(ledger),
                metrics: Arc::new(MetricsRegistry::default()),
                ..CloudState::default()
            },
        };

        let app = router_with(state.clone()).merge(
            axum::Router::new()
                .route(
                    "/v1/billing/alerts",
                    axum::routing::get(billing_api::billing_get_alerts_http)
                        .put(billing_api::billing_put_alerts_http),
                )
                .with_state(state),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let incoming_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let checkout_body = serde_json::to_vec(&json!({
            "plan_tier": "pro",
            "success_url": "https://intra.arkhe.example/ok",
            "cancel_url": "https://intra.arkhe.example/cancel"
        }))
        .unwrap();
        let portal_body = serde_json::to_vec(&json!({
            "return_url": "https://intra.arkhe.example/billing"
        }))
        .unwrap();
        let alerts_body = serde_json::to_vec(&json!({
            "thresholds": [
                {
                    "threshold_percent": 80,
                    "enabled": true,
                    "channel": "email",
                    "destination": "billing@acme.example"
                }
            ]
        }))
        .unwrap();

        let mutating_routes = [
            (
                "POST",
                "/v1/billing/checkout-sessions",
                checkout_body.as_slice(),
            ),
            (
                "POST",
                "/v1/billing/portal-sessions",
                portal_body.as_slice(),
            ),
            ("PUT", "/v1/billing/alerts", alerts_body.as_slice()),
        ];

        // 1. Unauthenticated requests receive 401 AUTH_REQUIRED with traceparent.
        for (method, path, body) in mutating_routes {
            let (st, raw) =
                raw_http_request(addr, method, path, &[("traceparent", incoming_tp)], body).await;
            assert_eq!(st, 401, "{method} {path}: {raw}");
            assert!(raw.contains("AUTH_REQUIRED"), "{method} {path}: {raw}");
            assert!(
                raw.to_ascii_lowercase().contains("traceparent:"),
                "{method} {path} missing traceparent: {raw}"
            );
        }

        // 2. API keys (billing:read, keys:manage, both), CallerTokens, and non-operator OIDC JWTs
        //    all receive HTTP 403 INSUFFICIENT_SCOPE with traceparent preserved.
        for (label, cred) in [
            ("billing_read_api_key", billing_key_bearer.as_str()),
            ("keys_manage_api_key", keys_manage_bearer.as_str()),
            ("billing_and_keys_api_key", billing_and_keys_bearer.as_str()),
            ("billing_caller_token", billing_token_bearer.as_str()),
            ("full_caller_token", full_token_bearer.as_str()),
            ("viewer_oidc", viewer_oidc.as_str()),
            ("roleless_oidc", roleless_oidc.as_str()),
        ] {
            for (method, path, body) in mutating_routes {
                let (st, raw) = raw_http_request(
                    addr,
                    method,
                    path,
                    &[
                        ("Authorization", cred),
                        ("traceparent", incoming_tp),
                        ("Accept-Language", "en-US"),
                    ],
                    body,
                )
                .await;
                assert_eq!(st, 403, "{label} {method} {path}: {raw}");
                assert!(
                    raw.contains("INSUFFICIENT_SCOPE"),
                    "{label} {method} {path}: {raw}"
                );
                assert!(
                    raw.contains("missing required scope 'billing:manage'"),
                    "{label} {method} {path}: {raw}"
                );
                assert!(
                    raw.to_ascii_lowercase().contains("traceparent:"),
                    "{label} {method} {path} missing traceparent: {raw}"
                );
            }
        }

        // Verify pt-BR localization on 403 rejection.
        let (st_pt, raw_pt) = raw_http_request(
            addr,
            "POST",
            "/v1/billing/portal-sessions",
            &[
                ("Authorization", &billing_key_bearer),
                ("traceparent", incoming_tp),
                ("Accept-Language", "pt-BR"),
            ],
            &portal_body,
        )
        .await;
        assert_eq!(st_pt, 403, "{raw_pt}");
        assert!(raw_pt.contains("INSUFFICIENT_SCOPE"), "{raw_pt}");
        assert!(
            raw_pt.contains("escopo obrigatório 'billing:manage'"),
            "{raw_pt}"
        );
        assert!(
            raw_pt.to_ascii_lowercase().contains("traceparent:"),
            "{raw_pt}"
        );

        // 3. OIDC JWTs with owner, admin, and operator roles succeed on all mutating endpoints.
        for (role_label, cred) in [
            ("owner", owner_oidc.as_str()),
            ("admin", admin_oidc.as_str()),
            ("operator", operator_oidc.as_str()),
        ] {
            let (sc, tc) = raw_http_request(
                addr,
                "POST",
                "/v1/billing/checkout-sessions",
                &[("Authorization", cred)],
                &checkout_body,
            )
            .await;
            assert_eq!(sc, 200, "{role_label} checkout: {tc}");

            let (sp, tp) = raw_http_request(
                addr,
                "POST",
                "/v1/billing/portal-sessions",
                &[("Authorization", cred)],
                &portal_body,
            )
            .await;
            assert_eq!(sp, 200, "{role_label} portal: {tp}");

            let (sa, ta) = raw_http_request(
                addr,
                "PUT",
                "/v1/billing/alerts",
                &[("Authorization", cred)],
                &alerts_body,
            )
            .await;
            assert_eq!(sa, 200, "{role_label} alerts: {ta}");
        }

        // 4. Read-only billing endpoints remain accessible to billing:read API keys.
        for path in [
            "/v1/billing/account",
            "/v1/billing/alerts",
            "/v1/billing/portal",
        ] {
            let (st, raw) = raw_http_request(
                addr,
                "GET",
                path,
                &[("Authorization", &billing_key_bearer)],
                b"",
            )
            .await;
            assert_eq!(st, 200, "GET {path}: {raw}");
        }
    }

    #[tokio::test]
    async fn api_key_http_requests_coalesce_last_used_and_defer_until_flush() {
        let api_keys = Arc::new(ApiKeyStore::new());
        let manage_key = api_keys
            .create(
                None,
                "tenant-async-lu",
                "seat-1",
                &api_keys::CreateApiKeyRequest {
                    name: "async-last-used-manager".into(),
                    seat: Some("seat-1".into()),
                    scopes: Some(vec!["keys:manage".into(), "verify:read".into()]),
                    environment: Some("test".into()),
                    expires_in_days: None,
                    expires_at: None,
                },
            )
            .await
            .unwrap();
        let revoked_key = api_keys
            .create(
                None,
                "tenant-async-lu",
                "seat-1",
                &api_keys::CreateApiKeyRequest {
                    name: "revoked-key".into(),
                    seat: Some("seat-1".into()),
                    scopes: Some(vec!["keys:manage".into()]),
                    environment: Some("test".into()),
                    expires_in_days: None,
                    expires_at: None,
                },
            )
            .await
            .unwrap();
        api_keys
            .revoke(None, "tenant-async-lu", &revoked_key.key.id)
            .await
            .unwrap();

        let state = AppState {
            pool: None,
            platform: None,
            caller_auth: None,
            tenant_rosters: None,
            wormgraph: Arc::new(WormGraph::new()),
            cloud: CloudState {
                api_keys: Arc::clone(&api_keys),
                ..CloudState::default()
            },
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router_with(state)).await.unwrap();
        });

        let bearer = format!("Bearer {}", manage_key.secret);

        // Send multiple authenticated HTTP requests before any flush occurs.
        let mut last_body = String::new();
        for _ in 0..3 {
            let (st, raw) = raw_http_request(
                addr,
                "GET",
                "/v1/auth/keys",
                &[
                    ("Authorization", &bearer),
                    ("x-arkhe-tenant", "tenant-async-lu"),
                ],
                b"",
            )
            .await;
            assert_eq!(st, 200, "{raw}");
            last_body = raw;
        }

        // Regression check: last_used_at MUST remain null until flush_last_used runs.
        // If synchronous per-request updates return, this assertion fails immediately.
        let body_json: serde_json::Value =
            serde_json::from_str(last_body.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        let key_entry = body_json["keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|k| k["id"] == manage_key.key.id)
            .expect("manage_key present in list");
        assert!(
            key_entry["last_used_at"].is_null(),
            "last_used_at must not be updated synchronously on HTTP auth hot path: {key_entry}"
        );
        assert_eq!(
            api_keys.pending_last_used_len(),
            1,
            "multiple requests with the same key must coalesce into one pending entry"
        );

        // Flush coalesced updates and verify last_used_at is now visible via HTTP.
        let flush_report = api_keys.flush_last_used(None).await;
        assert_eq!(flush_report.flushed, 1);
        assert_eq!(flush_report.tenants, 1);
        assert_eq!(api_keys.pending_last_used_len(), 0);

        let (st, raw) = raw_http_request(
            addr,
            "GET",
            "/v1/auth/keys",
            &[
                ("Authorization", &bearer),
                ("x-arkhe-tenant", "tenant-async-lu"),
            ],
            b"",
        )
        .await;
        assert_eq!(st, 200, "{raw}");
        let body_after: serde_json::Value =
            serde_json::from_str(raw.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        let key_entry_after = body_after["keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|k| k["id"] == manage_key.key.id)
            .expect("manage_key present in list after flush");
        assert!(
            key_entry_after["last_used_at"].is_string(),
            "last_used_at must be populated after flush: {key_entry_after}"
        );

        // Uniform HTTP 401 response preserved for revoked and unknown API keys.
        for bad_bearer in [
            format!("Bearer {}", revoked_key.secret),
            "Bearer ark_test_000000000000000000000000000000000000000000000000".to_string(),
        ] {
            let (st, raw) = raw_http_request(
                addr,
                "GET",
                "/v1/auth/keys",
                &[
                    ("Authorization", &bad_bearer),
                    ("x-arkhe-tenant", "tenant-async-lu"),
                ],
                b"",
            )
            .await;
            assert_eq!(st, 401, "{raw}");
            assert!(raw.contains("CALLER_CREDENTIAL_INVALID"), "{raw}");
        }
    }

    #[tokio::test]
    async fn api_key_cache_bounds_eviction_ttl_and_coalescing_last_used() {
        let store = ApiKeyStore::with_cache_config(std::time::Duration::from_millis(80), 2);
        let k1 = store
            .create(
                None,
                "tenant-a",
                "seat-a",
                &api_keys::CreateApiKeyRequest {
                    name: "k1".into(),
                    seat: Some("seat-a".into()),
                    scopes: Some(vec!["verify:read".into()]),
                    environment: Some("test".into()),
                    expires_in_days: Some(30),
                    expires_at: None,
                },
            )
            .await
            .unwrap();
        let k2 = store
            .create(
                None,
                "tenant-a",
                "seat-a",
                &api_keys::CreateApiKeyRequest {
                    name: "k2".into(),
                    seat: Some("seat-a".into()),
                    scopes: Some(vec!["verify:read".into()]),
                    environment: Some("test".into()),
                    expires_in_days: Some(30),
                    expires_at: None,
                },
            )
            .await
            .unwrap();
        let k3 = store
            .create(
                None,
                "tenant-b",
                "seat-b",
                &api_keys::CreateApiKeyRequest {
                    name: "k3".into(),
                    seat: Some("seat-b".into()),
                    scopes: Some(vec!["verify:read".into()]),
                    environment: Some("test".into()),
                    expires_in_days: Some(30),
                    expires_at: None,
                },
            )
            .await
            .unwrap();

        let t0 = chrono::Utc::now();
        // Negative lookups must NEVER be cached.
        for i in 0..10 {
            let bogus = format!("ark_test_invalid_{i:048x}");
            assert_eq!(
                store.verify_secret(None, None, &bogus, t0).await,
                Err(api_keys::VerifyKeyError::Invalid)
            );
        }
        assert_eq!(store.cached_entry_count(), 0);

        // Positive lookup caches entry and queues coalesced last_used_at.
        let v1 = store
            .verify_secret(None, None, &k1.secret, t0)
            .await
            .unwrap();
        assert_eq!(v1.id, k1.key.id);
        assert_eq!(v1.tenant_id, "tenant-a");
        assert_eq!(store.cached_entry_count(), 1);
        assert_eq!(store.pending_last_used_count(), 1);

        // Repeated warm hits return identical VerifiedApiKey and coalesce into 1 pending entry.
        let v1_warm = store
            .verify_secret(None, None, &k1.secret, t0 + chrono::Duration::seconds(1))
            .await
            .unwrap();
        assert_eq!(v1_warm, v1);
        assert_eq!(store.pending_last_used_count(), 1);

        // Wrong tenant hint on warm hit fails closed without polluting cache.
        assert_eq!(
            store
                .verify_secret(None, Some("tenant-other"), &k1.secret, t0)
                .await,
            Err(api_keys::VerifyKeyError::Invalid)
        );

        // Re-evaluates expires_at against `now` on warm cache hit.
        assert_eq!(
            store
                .verify_secret(None, None, &k1.secret, t0 + chrono::Duration::days(31))
                .await,
            Err(api_keys::VerifyKeyError::Expired)
        );

        // Capacity cap of 2 evicts oldest entry when inserting k2 and k3.
        store
            .verify_secret(None, None, &k2.secret, t0)
            .await
            .unwrap();
        assert_eq!(store.cached_entry_count(), 2);
        store
            .verify_secret(None, None, &k3.secret, t0)
            .await
            .unwrap();
        assert_eq!(store.cached_entry_count(), 2);

        // Revoke evicts locally immediately and subsequent verify returns Revoked.
        store.revoke(None, "tenant-a", &k2.key.id).await.unwrap();
        assert_eq!(
            store.verify_secret(None, None, &k2.secret, t0).await,
            Err(api_keys::VerifyKeyError::Revoked)
        );

        // Rotate evicts old key locally and re-evaluates grace_expires_at on subsequent hits.
        let rot = store
            .rotate(None, "tenant-b", &k3.key.id, Some(60))
            .await
            .unwrap();
        assert!(store
            .verify_secret(None, None, &k3.secret, t0)
            .await
            .is_ok());
        assert_eq!(
            store
                .verify_secret(
                    None,
                    None,
                    &k3.secret,
                    rot.grace_expires_at + chrono::Duration::seconds(1),
                )
                .await,
            Err(api_keys::VerifyKeyError::Expired)
        );

        // Listener disconnect simulation clears the entire local cache.
        assert!(store.cached_entry_count() >= 1);
        store.on_listener_disconnect();
        assert_eq!(store.cached_entry_count(), 0);

        // Short TTL expires cached entry naturally.
        store
            .verify_secret(None, None, &rot.secret, t0)
            .await
            .unwrap();
        assert_eq!(store.cached_entry_count(), 1);
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        // Re-verifying after TTL succeeds via cold lookup and refreshes entry.
        store
            .verify_secret(None, None, &rot.secret, t0)
            .await
            .unwrap();
        assert_eq!(store.cached_entry_count(), 1);
    }

    #[tokio::test]
    #[ignore = "requires DATABASE_URL with cloud billing RLS migrations applied"]
    async fn scoped_caller_and_authenticate_request_postgres_single_rtt_read_path() {
        use sqlx::Row;

        let url = std::env::var("DATABASE_URL")
            .expect("DATABASE_URL must be set for ignored PostgreSQL tests");
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(8)
            .connect(&url)
            .await
            .expect("connect to postgres");

        let suffix = chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0);
        let tenant_id = format!("tenant-scoped-pg-{suffix}");
        let writer_store = ApiKeyStore::new();
        let keys_key = writer_store
            .create(
                Some(&pool),
                &tenant_id,
                "seat-pg",
                &api_keys::CreateApiKeyRequest {
                    name: "pg-scoped-keys-manage".into(),
                    seat: Some("seat-pg".into()),
                    scopes: Some(vec!["keys:manage".into()]),
                    environment: Some("live".into()),
                    expires_in_days: Some(30),
                    expires_at: None,
                },
            )
            .await
            .expect("create keys_manage key");
        let verify_only_key = writer_store
            .create(
                Some(&pool),
                &tenant_id,
                "seat-pg",
                &api_keys::CreateApiKeyRequest {
                    name: "pg-scoped-verify-only".into(),
                    seat: Some("seat-pg".into()),
                    scopes: Some(vec!["verify:read".into()]),
                    environment: Some("live".into()),
                    expires_in_days: Some(30),
                    expires_at: None,
                },
            )
            .await
            .expect("create verify_only key");

        // Fresh ApiKeyStore::new() simulates a pod with zero warm in-memory state.
        let idp_pub = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&[0x77u8; 32])
                .verifying_key()
                .to_bytes(),
        );
        let oidc = arkhe_platform::OidcConfig {
            schema: arkhe_platform::OIDC_CONFIG_SCHEMA.into(),
            issuer: "https://idp.arkhe.example".into(),
            audience: "arkhe-cloud".into(),
            clock_skew_seconds: 60,
            jwks: vec![arkhe_platform::JwkEd25519 {
                kid: "idp-pg-single-rtt".into(),
                public_key_hex: idp_pub,
                active: true,
            }],
        };
        let fresh_store = Arc::new(ApiKeyStore::new());
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let listener_handle =
            Arc::clone(&fresh_store).spawn_invalidation_listener(pool.clone(), shutdown_rx);
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;

        let metrics = Arc::new(MetricsRegistry::default());
        let state = AppState {
            pool: Some(pool.clone()),
            cloud: CloudState {
                oidc: Some(oidc),
                api_keys: Arc::clone(&fresh_store),
                metrics: Arc::clone(&metrics),
                ..CloudState::default()
            },
            ..AppState::default()
        };

        // 1. Direct authenticate_request regression check WITHOUT x-arkhe-tenant header.
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {}", keys_key.secret).parse().unwrap(),
        );
        let caller = authenticate_request(&state, &headers)
            .await
            .expect("authenticate_request must succeed via single-RTT lookup")
            .expect("caller must be present");
        assert_eq!(caller.tenant.as_deref(), Some(tenant_id.as_str()));
        assert_eq!(caller.seat, "seat-pg");
        assert_eq!(caller.scopes, vec!["keys:manage".to_string()]);
        assert_eq!(fresh_store.pending_last_used_count(), 1);

        // Regression assertion: fails immediately if synchronous UPDATE returns.
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
            .bind(&tenant_id)
            .execute(&mut *tx)
            .await
            .unwrap();
        let last_used: Option<chrono::DateTime<chrono::Utc>> =
            sqlx::query("SELECT last_used_at FROM api_keys WHERE id = $1")
                .bind(&keys_key.key.id)
                .fetch_one(&mut *tx)
                .await
                .unwrap()
                .get("last_used_at");
        tx.commit().await.unwrap();
        assert_eq!(
            last_used, None,
            "authenticate_request must use read-only single-RTT lookup without synchronous UPDATE"
        );

        // 2. End-to-end ScopedCaller<KeysManage> HTTP route check WITHOUT x-arkhe-tenant.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, router_with(state)).await;
        });

        let keys_bearer = format!("Bearer {}", keys_key.secret);
        let verify_bearer = format!("Bearer {}", verify_only_key.secret);

        let (st_ok, raw_ok) = raw_http_request(
            addr,
            "GET",
            "/v1/auth/keys",
            &[("Authorization", &keys_bearer)],
            b"",
        )
        .await;
        assert_eq!(st_ok, 200, "{raw_ok}");
        assert!(raw_ok.contains(&keys_key.key.id), "{raw_ok}");

        let (st_forbidden, raw_forbidden) = raw_http_request(
            addr,
            "GET",
            "/v1/auth/keys",
            &[("Authorization", &verify_bearer)],
            b"",
        )
        .await;
        assert_eq!(st_forbidden, 403, "{raw_forbidden}");
        assert!(
            raw_forbidden.contains("INSUFFICIENT_SCOPE"),
            "{raw_forbidden}"
        );

        // 3. Immediate revocation enforcement via LISTEN/NOTIFY -> uniform HTTP 401 + auth_rejected_revoked metric.
        let cached_before_revoke = fresh_store.cached_entry_count();
        writer_store
            .revoke(Some(&pool), &tenant_id, &keys_key.key.id)
            .await
            .expect("revoke keys_key");
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        while fresh_store.cached_entry_count() >= cached_before_revoke
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let (st_revoked, raw_revoked) = raw_http_request(
            addr,
            "GET",
            "/v1/auth/keys",
            &[("Authorization", &keys_bearer)],
            b"",
        )
        .await;
        assert_eq!(st_revoked, 401, "{raw_revoked}");
        assert!(
            raw_revoked.contains("CALLER_CREDENTIAL_INVALID"),
            "{raw_revoked}"
        );
        assert_eq!(metrics.auth_rejected_revoked.load(Ordering::Relaxed), 1);

        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), listener_handle).await;
    }

    #[tokio::test]
    async fn tenant_keys_manage_cannot_revoke_other_tenant_token() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("arkhe-tenant-scoped-revoke-{stamp}"));
        emit_gate0(&dir).unwrap();

        let idp_seed = [0x61u8; 32];
        let idp_pub = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&idp_seed)
                .verifying_key()
                .to_bytes(),
        );
        let caller_seed = [0x62u8; 32];
        let caller_pub = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&caller_seed)
                .verifying_key()
                .to_bytes(),
        );

        let oidc = arkhe_platform::OidcConfig {
            schema: arkhe_platform::OIDC_CONFIG_SCHEMA.into(),
            issuer: "https://idp.arkhe.cloud".into(),
            audience: "arkhe-verify-api".into(),
            clock_skew_seconds: 30,
            jwks: vec![arkhe_platform::JwkEd25519 {
                kid: "idp-1".into(),
                public_key_hex: idp_pub,
                active: true,
            }],
        };

        let api_keys = Arc::new(ApiKeyStore::new());
        let tenant_a_km = api_keys
            .create(
                None,
                "tenant-a",
                "tenant-a",
                &api_keys::CreateApiKeyRequest {
                    name: "tenant-a-keys-manage".into(),
                    seat: Some("tenant-a".into()),
                    scopes: Some(vec!["keys:manage".into(), "verify:read".into()]),
                    environment: Some("test".into()),
                    expires_in_days: Some(30),
                    expires_at: None,
                },
            )
            .await
            .unwrap();
        let tenant_a_km_bearer = format!("Bearer {}", tenant_a_km.secret);

        let state = AppState {
            caller_auth: Some(arkhe_platform::CallerAuthKey {
                schema: arkhe_platform::CALLER_AUTH_KEY_SCHEMA.into(),
                public_key_hex: caller_pub,
            }),
            cloud: CloudState {
                oidc: Some(oidc.clone()),
                revocations: Some(Arc::new(arkhe_platform::RevocationList::new())),
                api_keys,
                ..CloudState::default()
            },
            ..AppState::default()
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router_with(state)).await.unwrap();
        });

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        let claims_a = arkhe_platform::OidcClaims {
            iss: oidc.issuer.clone(),
            aud: oidc.audience.clone(),
            sub: "svc-tenant-a".into(),
            jti: "jti-tenant-a-1".into(),
            iat: now - 10,
            nbf: Some(now - 10),
            exp: now + 600,
            tenant: "tenant-a".into(),
            seat: "tenant-a".into(),
            roles: vec!["verifier".into()],
        };
        let claims_b = arkhe_platform::OidcClaims {
            sub: "svc-tenant-b".into(),
            jti: "jti-tenant-b-1".into(),
            tenant: "tenant-b".into(),
            seat: "tenant-b".into(),
            ..claims_a.clone()
        };
        let claims_op = arkhe_platform::OidcClaims {
            sub: "svc-operator".into(),
            jti: "jti-operator-1".into(),
            roles: vec!["operator".into()],
            ..claims_a.clone()
        };
        let jwt_a = format!(
            "Bearer {}",
            arkhe_platform::sign_oidc_jwt("idp-1", &claims_a, idp_seed).unwrap()
        );
        let jwt_b = format!(
            "Bearer {}",
            arkhe_platform::sign_oidc_jwt("idp-1", &claims_b, idp_seed).unwrap()
        );
        let jwt_op = format!(
            "Bearer {}",
            arkhe_platform::sign_oidc_jwt("idp-1", &claims_op, idp_seed).unwrap()
        );

        let ct_a = arkhe_platform::sign_caller_token_with_scopes(
            "tenant-a",
            "svc-a",
            now - 10,
            now + 600,
            "nonce-tenant-a-1",
            &["verify:read".to_string()],
            caller_seed,
        )
        .unwrap();
        let ct_a_bearer = format!(
            "Bearer {}",
            arkhe_platform::encode_caller_token_bearer(&ct_a).unwrap()
        );
        let ct_b = arkhe_platform::sign_caller_token_with_scopes(
            "tenant-b",
            "svc-b",
            now - 10,
            now + 600,
            "nonce-tenant-b-1",
            &["verify:read".to_string()],
            caller_seed,
        )
        .unwrap();
        let ct_b_bearer = format!(
            "Bearer {}",
            arkhe_platform::encode_caller_token_bearer(&ct_b).unwrap()
        );

        let receipt: Value = arkhe_flow::read_json(&dir.join("admission.json")).unwrap();
        let trust: Value = arkhe_flow::read_json(&dir.join("trust.json")).unwrap();
        let verify_payload = serde_json::to_vec(&json!({
            "receipt": receipt,
            "trust": trust,
            "expect_purpose": GATE0_PURPOSE,
            "subject_sha256": sha256_hex(GATE0_SUBJECT),
            "policy_sha256": sha256_hex(&policy_bytes()),
        }))
        .unwrap();

        // Tenant A with keys:manage attempts to revoke Tenant B's JWT jti and CallerToken nonce.
        for target_id in ["jti-tenant-b-1", "nonce-tenant-b-1"] {
            let body = serde_json::to_vec(&json!({
                "token_id": target_id,
                "expires_at": now + 600,
            }))
            .unwrap();
            let (st, raw) = raw_http_request(
                addr,
                "POST",
                "/v1/auth/revoke",
                &[("Authorization", &tenant_a_km_bearer)],
                &body,
            )
            .await;
            assert_eq!(st, 200, "{raw}");
        }

        // Tenant B's JWT and CallerToken MUST still succeed with HTTP 200 on /v1/verify.
        let (st_b_jwt, raw_b_jwt) = raw_http_request(
            addr,
            "POST",
            "/v1/verify",
            &[("Authorization", &jwt_b)],
            &verify_payload,
        )
        .await;
        assert_eq!(
            st_b_jwt, 200,
            "Tenant B JWT was revoked by Tenant A: {raw_b_jwt}"
        );

        let (st_b_ct, raw_b_ct) = raw_http_request(
            addr,
            "POST",
            "/v1/verify",
            &[("Authorization", &ct_b_bearer)],
            &verify_payload,
        )
        .await;
        assert_eq!(
            st_b_ct, 200,
            "Tenant B CallerToken was revoked by Tenant A: {raw_b_ct}"
        );

        // Non-operator Tenant A cannot create permanent (expires_at <= 0) revocation entries.
        let bad_exp_body = serde_json::to_vec(&json!({
            "token_id": "jti-tenant-a-1",
            "expires_at": 0,
        }))
        .unwrap();
        let (st_bad_exp, raw_bad_exp) = raw_http_request(
            addr,
            "POST",
            "/v1/auth/revoke",
            &[("Authorization", &tenant_a_km_bearer)],
            &bad_exp_body,
        )
        .await;
        assert_eq!(st_bad_exp, 400, "{raw_bad_exp}");
        assert!(raw_bad_exp.contains("INVALID_EXPIRES_AT"), "{raw_bad_exp}");

        // Tenant A CAN revoke its own JWT and CallerToken.
        for own_id in ["jti-tenant-a-1", "nonce-tenant-a-1"] {
            let body = serde_json::to_vec(&json!({
                "token_id": own_id,
                "expires_at": now + 600,
            }))
            .unwrap();
            let (st, raw) = raw_http_request(
                addr,
                "POST",
                "/v1/auth/revoke",
                &[("Authorization", &tenant_a_km_bearer)],
                &body,
            )
            .await;
            assert_eq!(st, 200, "{raw}");
        }
        for bearer in [&jwt_a, &ct_a_bearer] {
            let (st, raw) = raw_http_request(
                addr,
                "POST",
                "/v1/verify",
                &[("Authorization", bearer)],
                &verify_payload,
            )
            .await;
            assert_eq!(st, 401, "{raw}");
            assert!(raw.contains("TOKEN_REVOKED"), "{raw}");
        }

        // OIDC operator CAN revoke Tenant B's JWT and CallerToken globally.
        for target_id in ["jti-tenant-b-1", "nonce-tenant-b-1"] {
            let body = serde_json::to_vec(&json!({
                "token_id": target_id,
                "expires_at": now + 600,
            }))
            .unwrap();
            let (st, raw) = raw_http_request(
                addr,
                "POST",
                "/v1/auth/revoke",
                &[("Authorization", &jwt_op)],
                &body,
            )
            .await;
            assert_eq!(st, 200, "{raw}");
        }
        for bearer in [&jwt_b, &ct_b_bearer] {
            let (st, raw) = raw_http_request(
                addr,
                "POST",
                "/v1/verify",
                &[("Authorization", bearer)],
                &verify_payload,
            )
            .await;
            assert_eq!(st, 401, "{raw}");
            assert!(raw.contains("TOKEN_REVOKED"), "{raw}");
        }

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn revoke_endpoint_fails_closed_when_revocations_enabled_without_auth_provider() {
        let state = AppState {
            cloud: CloudState {
                revocations: Some(Arc::new(arkhe_platform::RevocationList::new())),
                ..CloudState::default()
            },
            ..AppState::default()
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router_with(state)).await.unwrap();
        });

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let body = serde_json::to_vec(&json!({
            "token_id": "jti-unauth-1",
            "expires_at": now + 600,
        }))
        .unwrap();
        let (st, raw) = raw_http_request(addr, "POST", "/v1/auth/revoke", &[], &body).await;
        assert_eq!(st, 401, "{raw}");
        assert!(raw.contains("AUTH_REQUIRED"), "{raw}");
    }

    #[test]
    fn read_frame_rejects_oversized_header_line_and_excessive_headers_fail_closed() {
        use std::io::Cursor;

        // 1. Frame válido dentro dos limites continua sendo aceito.
        let valid_body = br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
        let valid_frame = format!(
            "Content-Length: {}\r\n\r\n{}",
            valid_body.len(),
            std::str::from_utf8(valid_body).unwrap()
        );
        let mut cursor = Cursor::new(valid_frame.into_bytes());
        let parsed = read_frame(&mut cursor)
            .expect("frame MCP válido deve ser aceito")
            .expect("frame MCP presente");
        assert_eq!(parsed["method"], "ping");

        // 2. Linha de cabeçalho acima de MAX_MCP_HEADER_LINE_BYTES (sem quebra de linha) deve falhar fechado.
        let oversized_line = format!(
            "X-Oversized: {}\r\n\r\n",
            "a".repeat(MAX_MCP_HEADER_LINE_BYTES)
        );
        let mut oversized_cursor = Cursor::new(oversized_line.into_bytes());
        let err = read_frame(&mut oversized_cursor).expect_err(
            "linha de cabeçalho acima de MAX_MCP_HEADER_LINE_BYTES deve falhar fechado",
        );
        assert!(
            err.to_string().contains("FAIL_CLOSED"),
            "erro inesperado para linha de cabeçalho longa: {err}"
        );

        // 3. Linha longa sem terminador `\n` acima do limite também deve falhar fechado.
        let unterminated = vec![b'A'; MAX_MCP_HEADER_LINE_BYTES + 128];
        let mut unterminated_cursor = Cursor::new(unterminated);
        let err = read_frame(&mut unterminated_cursor)
            .expect_err("linha longa sem terminador deve falhar fechado");
        assert!(
            err.to_string().contains("FAIL_CLOSED"),
            "erro inesperado para linha sem terminador: {err}"
        );

        // 4. Quantidade de linhas de cabeçalho acima de MAX_MCP_HEADER_LINES deve falhar fechado.
        let mut excessive_headers = String::new();
        for i in 0..=MAX_MCP_HEADER_LINES {
            excessive_headers.push_str(&format!("X-Header-{i}: ok\r\n"));
        }
        excessive_headers.push_str(&format!(
            "Content-Length: {}\r\n\r\n{}",
            valid_body.len(),
            std::str::from_utf8(valid_body).unwrap()
        ));
        let mut excessive_cursor = Cursor::new(excessive_headers.into_bytes());
        let err = read_frame(&mut excessive_cursor)
            .expect_err("mais de MAX_MCP_HEADER_LINES cabeçalhos devem falhar fechado");
        assert!(
            err.to_string().contains("FAIL_CLOSED"),
            "erro inesperado para excesso de cabeçalhos: {err}"
        );
    }

    #[test]
    fn stripe_startup_rejects_test_key_in_production() {
        fn build_env<'a>(
            arkhe_env: Option<&'a str>,
            secret_key: &'a str,
        ) -> std::collections::HashMap<&'static str, &'a str> {
            let mut vars = std::collections::HashMap::from([
                ("ARKHE_STRIPE_SECRET_KEY", secret_key),
                ("ARKHE_STRIPE_PRICE_STARTER", "price_1QkStarterReal"),
                ("ARKHE_STRIPE_PRICE_PRO", "price_1QkProReal"),
                ("ARKHE_STRIPE_PRICE_ENTERPRISE", "price_1QkEnterpriseReal"),
                (
                    "ARKHE_BILLING_ALLOWED_REDIRECT_ORIGINS",
                    "https://verify.arkhe.cloud",
                ),
            ]);
            if let Some(env_val) = arkhe_env {
                vars.insert("ARKHE_ENV", env_val);
            }
            vars
        }

        // Em produção explícita e com ARKHE_ENV ausente (padrão fail-closed = Production),
        // chaves de teste devem falhar fechado na inicialização.
        for arkhe_env in [Some("production"), None] {
            for bad_key in ["sk_test_12345", "rk_test_12345", "pk_test_12345"] {
                let vars = build_env(arkhe_env, bad_key);
                let err = load_stripe_checkout_config_from_lookup(|k| {
                    vars.get(k).map(|v| (*v).to_string())
                })
                .expect_err(&format!(
                    "startup Stripe deve rejeitar '{bad_key}' quando ARKHE_ENV={arkhe_env:?}"
                ));
                assert!(
                    err.to_string().contains("FAIL_CLOSED"),
                    "esperava erro FAIL_CLOSED para '{bad_key}', obteve: {err}"
                );
            }
        }

        // Em produção com chave live válida, o startup deve aceitar.
        for live_key in ["sk_live_prod_valid_key", "rk_live_prod_valid_key"] {
            let vars = build_env(Some("production"), live_key);
            let cfg =
                load_stripe_checkout_config_from_lookup(|k| vars.get(k).map(|v| (*v).to_string()))
                    .expect("startup Stripe deve aceitar chave live em produção")
                    .expect("configuração Stripe deve estar presente");
            assert_eq!(cfg.secret_key, live_key);
        }

        // Em development e staging, chaves de teste são aceitas.
        for non_prod in ["development", "staging"] {
            let vars = build_env(Some(non_prod), "sk_test_12345");
            let cfg =
                load_stripe_checkout_config_from_lookup(|k| vars.get(k).map(|v| (*v).to_string()))
                    .expect("startup Stripe deve aceitar chave de teste fora de produção")
                    .expect("configuração Stripe deve estar presente");
            assert_eq!(cfg.secret_key, "sk_test_12345");
        }
    }

    #[test]
    fn read_frame_rejects_duplicate_json_keys_fail_closed() {
        use std::io::Cursor;

        // 1. Chave duplicada no nível raiz (`method` sombreado) deve falhar fechado (F0.1).
        let dup_root = br#"{"jsonrpc":"2.0","id":1,"method":"ping","method":"tools/call"}"#;
        let frame_root = format!(
            "Content-Length: {}\r\n\r\n{}",
            dup_root.len(),
            std::str::from_utf8(dup_root).unwrap()
        );
        let mut cursor_root = Cursor::new(frame_root.into_bytes());
        let err_root = read_frame(&mut cursor_root)
            .expect_err("read_frame deve rejeitar chave JSON duplicada no nível raiz (F0.1)");
        assert!(
            err_root.to_string().contains("duplicate JSON object key"),
            "erro esperado mencionando chave duplicada, obtido: {err_root}"
        );

        // 2. Chave duplicada aninhada em `params.arguments` também deve falhar fechado.
        let dup_nested = br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"verify_receipt","arguments":{"tenant":"a","tenant":"b"}}}"#;
        let frame_nested = format!(
            "Content-Length: {}\r\n\r\n{}",
            dup_nested.len(),
            std::str::from_utf8(dup_nested).unwrap()
        );
        let mut cursor_nested = Cursor::new(frame_nested.into_bytes());
        let err_nested = read_frame(&mut cursor_nested)
            .expect_err("read_frame deve rejeitar chave JSON duplicada aninhada (F0.1)");
        assert!(
            err_nested.to_string().contains("duplicate JSON object key"),
            "erro esperado mencionando chave duplicada aninhada, obtido: {err_nested}"
        );
    }

    #[tokio::test]
    async fn verify_http_rejects_duplicate_json_keys_with_400() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router_with(AppState::default()))
                .await
                .unwrap();
        });

        let dup_payload = br#"{"tenant":"a","tenant":"b","receipt":{},"trust":{}}"#;
        let (st, raw) = raw_http_request(addr, "POST", "/v1/verify", &[], dup_payload).await;
        assert_eq!(
            st, 400,
            "POST /v1/verify deve rejeitar chave JSON duplicada com HTTP 400: {raw}"
        );
        assert!(
            raw.contains("DUPLICATE_JSON_KEY") || raw.contains("duplicate JSON object key"),
            "resposta HTTP 400 deve sinalizar chave duplicada F0.1: {raw}"
        );
    }

    #[test]
    fn tenant_rosters_load_rejects_duplicate_json_keys_fail_closed() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("arkhe-rosters-dup-{stamp}.json"));
        let trust_raw = include_str!("../../../fixtures/gate0/trust.json");
        let dup_rosters = format!(
            r#"{{"schema":"{TENANT_ROSTERS_SCHEMA}","tenants":{{"gate0":[{trust_raw}],"gate0":[{trust_raw}]}}}}"#
        );
        std::fs::write(&path, dup_rosters).unwrap();

        let result = TenantRosters::load(&path);
        let _ = std::fs::remove_file(&path);

        let err = result.expect_err(
            "TenantRosters::load deve rejeitar chaves JSON duplicadas em tenants (F0.1)",
        );
        assert!(
            err.to_string().contains("duplicate"),
            "erro esperado mencionando chave duplicada, obtido: {err}"
        );
    }

    #[test]
    fn tenant_rosters_load_rejects_duplicate_keys() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("arkhe-rosters-dup-simple-{stamp}.json"));
        let dup_rosters = r#"{"schema":"arkhe-tenant-rosters/v1","tenants":{"acme":[],"acme":[]}}"#;
        std::fs::write(&path, dup_rosters).unwrap();

        let err = TenantRosters::load(&path)
            .expect_err("TenantRosters::load deve rejeitar chave de tenant duplicada (F0.1)");
        let _ = std::fs::remove_file(&path);
        let msg = err.to_string();
        assert!(
            msg.contains("duplicate JSON object key") || msg.contains("chaves duplicadas"),
            "erro inesperado para chave duplicada em TenantRosters::load: {msg}"
        );
    }

    #[tokio::test]
    async fn verify_http_rejects_duplicate_json_keys_with_problem_details() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = router(None);
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let receipt_raw = include_str!("../../../fixtures/gate0/admission.json");
        // Duplicação de chave dentro de `trust.keys` (`BTreeMap`) seria aceita silenciosamente por `axum::Json`.
        let dup_payload = format!(
            r#"{{"receipt":{receipt_raw},"trust":{{"schema":"arkhe-trust/v1","purpose":"gate0-lab","keys":{{"flow":"{}","flow":"8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"}}}},"expect_purpose":"gate0-lab"}}"#,
            "00".repeat(32)
        );

        let (status, raw) =
            raw_http_request(addr, "POST", "/v1/verify", &[], dup_payload.as_bytes()).await;
        assert_eq!(
            status, 400,
            "POST /v1/verify deve retornar 400 Bad Request para chave JSON duplicada: {raw}"
        );
        assert!(
            raw.to_ascii_lowercase()
                .contains("content-type: application/problem+json"),
            "esperado Content-Type application/problem+json (RFC 9457): {raw}"
        );
        let body: Value = serde_json::from_str(raw.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(body["status"], 400, "body={body}");
        assert_eq!(body["code"], "DUPLICATE_JSON_KEY", "body={body}");
        assert!(
            body["type"]
                .as_str()
                .is_some_and(|t| t.starts_with("urn:arkhe:problem:")),
            "ProblemDetails.type inválido: {body}"
        );
        assert!(
            body["detail"]
                .as_str()
                .is_some_and(|d| d.contains("duplicate")),
            "ProblemDetails.detail deve mencionar duplicate: {body}"
        );
    }
}
