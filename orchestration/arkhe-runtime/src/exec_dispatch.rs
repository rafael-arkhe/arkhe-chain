//! Host-side `AsyncCapabilityExecutor` backed by `arkhe-exec-adapter` and direct
//! external provider clients.
//!
//! Security boundary:
//! - External provider credentials remain on the host runtime side and are never
//!   accepted from agent payloads.
//! - Cognitive modules never write directly to this executor or approve their own analysis.
//! - Every execution artifact is checked against deterministic `arkhe-exec-adapter`
//!   invariants and committed to the evidence store before invoking the configured
//!   external provider with an idempotency key derived from `WorkIntent::operation_id()`.
//! - Unconfigured providers fail closed.

use crate::control_plane::{BrokerDispatchEnqueue, FencedDispatchJob};
use arkhe_core::{
    evidence::EvidenceCommitter,
    work::{WorkIntent, WorkIntentType},
    Digest32,
};
use arkhe_exec_adapter::{
    InvariantProfile, Registry, RunReport, TaskSpec, admit, invariants::NoDirectIdentifier,
};
use arkhe_governance::PolicyBinding;
use arkhe_kernel::{broker::AsyncCapabilityExecutor, classify, intent_action_name, Classification};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, env, fs, sync::Arc, time::Duration};

/// Returns `true` for work intents that trigger governed external effects and
/// must be routed to the isolated broker daemon via `PgBrokerDispatchEnqueue`.
pub fn is_external_effect_intent(intent_type: &WorkIntentType) -> bool {
    classify(intent_type) == Classification::Protected
}

/// Outbound execution request sent to a configured external provider after
/// `arkhe_exec_adapter::admit` succeeds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalProviderRequest {
    pub intent_digest: String,
    pub operation_id: String,
    /// Idempotency key strictly derived from `WorkIntent::operation_id().to_hex()`.
    pub idempotency_key: String,
    pub requested_by: String,
    pub intent_type: String,
    pub target: String,
    pub parameters_digest: String,
    pub analysis_digest: String,
    pub source_digest: String,
    pub output_digest: String,
    pub invariant_id: String,
    pub module_id: String,
}

/// Receipt returned by a configured external provider after executing an effect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalProviderReceipt {
    pub provider_id: String,
    pub receipt_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default)]
    pub raw: Value,
}

/// External provider adapter invoked synchronously by [`ExecAdapterCapabilityExecutor`]
/// after deterministic `arkhe-exec-adapter` admission succeeds.
#[async_trait]
pub trait ExternalProviderClient: Send + Sync {
    async fn dispatch(
        &self,
        request: &ExternalProviderRequest,
    ) -> Result<ExternalProviderReceipt, String>;
}

/// Fail-closed default provider client used when no external provider is configured.
pub struct UnconfiguredProviderClient;

#[async_trait]
impl ExternalProviderClient for UnconfiguredProviderClient {
    async fn dispatch(
        &self,
        request: &ExternalProviderRequest,
    ) -> Result<ExternalProviderReceipt, String> {
        Err(format!(
            "external provider not configured for intent_type={} operation_id={}",
            request.intent_type, request.operation_id
        ))
    }
}

/// Single HTTP provider endpoint configuration bound on the host runtime.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpProviderEndpointConfig {
    pub provider_id: String,
    pub endpoint_url: String,
    pub bearer_token: String,
    #[serde(default = "default_provider_timeout_secs")]
    pub timeout_secs: u64,
}

fn default_provider_timeout_secs() -> u64 {
    15
}

/// Host-side provider routing map (`intent_type` name or `"*"` -> HTTP endpoint config).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpExternalProviderConfig {
    pub providers: BTreeMap<String, HttpProviderEndpointConfig>,
}

#[derive(Debug, Deserialize)]
struct ProviderHttpResponse {
    receipt_id: String,
    #[serde(default)]
    status: Option<String>,
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
}

fn validate_provider_url(url: &str, allow_loopback_http: bool) -> Result<(), String> {
    let trimmed = url.trim();
    if trimmed.starts_with("https://") {
        let host = trimmed.trim_start_matches("https://");
        if host.is_empty() || host.starts_with('/') {
            return Err("provider endpoint_url must include a host".into());
        }
        return Ok(());
    }
    if allow_loopback_http
        && (trimmed.starts_with("http://127.0.0.1:")
            || trimmed.starts_with("http://localhost:")
            || trimmed.starts_with("http://[::1]:"))
    {
        return Ok(());
    }
    Err("provider endpoint_url must use https://".into())
}

/// Direct HTTP external provider client sending `Idempotency-Key` derived from
/// `WorkIntent::operation_id()` and bearer credentials held on the host runtime.
pub struct HttpExternalProviderClient {
    config: HttpExternalProviderConfig,
    client: reqwest::Client,
}

impl HttpExternalProviderClient {
    /// Production constructor: enforces `https://`, non-empty provider IDs, and
    /// bearer tokens of at least 16 bytes.
    pub fn new(config: HttpExternalProviderConfig) -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .build()
            .map_err(|e| format!("failed to build external provider HTTP client: {e}"))?;
        Self::new_with_client(config, client, false)
    }

    /// Constructor accepting a custom `reqwest::Client` and explicit loopback HTTP
    /// allowance for local integration tests.
    pub fn new_with_client(
        config: HttpExternalProviderConfig,
        client: reqwest::Client,
        allow_loopback_http: bool,
    ) -> Result<Self, String> {
        if config.providers.is_empty() {
            return Err(
                "external provider configuration must contain at least one provider".into(),
            );
        }
        for (action, ep) in &config.providers {
            if action.trim().is_empty() || ep.provider_id.trim().is_empty() {
                return Err(format!(
                    "invalid external provider configuration for action '{action}'"
                ));
            }
            if ep.timeout_secs == 0 || ep.timeout_secs > 120 {
                return Err(format!(
                    "external provider timeout_secs for action '{action}' must be between 1 and 120"
                ));
            }
            validate_provider_url(&ep.endpoint_url, allow_loopback_http)
                .map_err(|e| format!("invalid endpoint_url for action '{action}': {e}"))?;
            if ep.bearer_token.trim().len() < 16 {
                return Err(format!(
                    "external provider bearer_token for action '{action}' must be at least 16 bytes"
                ));
            }
        }
        Ok(Self { config, client })
    }

    fn resolve_endpoint(&self, intent_type: &str) -> Option<&HttpProviderEndpointConfig> {
        self.config
            .providers
            .get(intent_type)
            .or_else(|| self.config.providers.get("*"))
    }
}

#[async_trait]
impl ExternalProviderClient for HttpExternalProviderClient {
    async fn dispatch(
        &self,
        request: &ExternalProviderRequest,
    ) -> Result<ExternalProviderReceipt, String> {
        let endpoint = self.resolve_endpoint(&request.intent_type).ok_or_else(|| {
            format!(
                "external provider not configured for intent_type={}",
                request.intent_type
            )
        })?;

        let resp = self
            .client
            .post(&endpoint.endpoint_url)
            .timeout(Duration::from_secs(endpoint.timeout_secs))
            .bearer_auth(endpoint.bearer_token.trim())
            .header("Idempotency-Key", &request.idempotency_key)
            .json(request)
            .send()
            .await
            .map_err(|e| {
                format!(
                    "external provider '{}' transport/timeout error: {e}",
                    endpoint.provider_id
                )
            })?;

        let status = resp.status();
        if !status.is_success() {
            return Err(format!(
                "external provider '{}' rejected execution: HTTP {status}",
                endpoint.provider_id
            ));
        }

        let parsed = resp.json::<ProviderHttpResponse>().await.map_err(|e| {
            format!(
                "invalid response JSON from external provider '{}': {e}",
                endpoint.provider_id
            )
        })?;
        if parsed.receipt_id.trim().is_empty() {
            return Err(format!(
                "external provider '{}' returned empty receipt_id",
                endpoint.provider_id
            ));
        }

        Ok(ExternalProviderReceipt {
            provider_id: endpoint.provider_id.clone(),
            receipt_id: parsed.receipt_id,
            status: parsed.status,
            raw: Value::Object(parsed.extra.into_iter().collect()),
        })
    }
}

/// Load external provider routing configuration from `ARKHE_EXEC_PROVIDERS_PATH`
/// or `ARKHE_EXEC_PROVIDERS_JSON`.
///
/// When neither variable is set, returns [`UnconfiguredProviderClient`] so all
/// execution attempts fail closed until a provider is explicitly configured.
pub fn load_provider_client_from_env() -> Result<Arc<dyn ExternalProviderClient>, String> {
    let raw =
        if let Ok(path) = env::var("ARKHE_EXEC_PROVIDERS_PATH") {
            if !path.trim().is_empty() {
                Some(fs::read_to_string(&path).map_err(|e| {
                    format!("failed to read ARKHE_EXEC_PROVIDERS_PATH ({path}): {e}")
                })?)
            } else {
                None
            }
        } else if let Ok(inline) = env::var("ARKHE_EXEC_PROVIDERS_JSON") {
            if !inline.trim().is_empty() {
                Some(inline)
            } else {
                None
            }
        } else {
            None
        };

    let Some(raw) = raw else {
        return Ok(Arc::new(UnconfiguredProviderClient));
    };
    let config: HttpExternalProviderConfig = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid external provider configuration JSON: {e}"))?;
    let client = HttpExternalProviderClient::new(config)?;
    Ok(Arc::new(client))
}

/// Host-owned executor that couples `LiveDispatchPipeline` to `arkhe-exec-adapter`
/// and a configured [`ExternalProviderClient`].
pub struct ExecAdapterCapabilityExecutor<C: EvidenceCommitter + Send + Sync + 'static> {
    store: Arc<C>,
    registry: Registry,
    invariant_id: String,
    module_id: String,
    module_version: String,
    local_evidence_only: bool,
    provider: Arc<dyn ExternalProviderClient>,
}

impl<C: EvidenceCommitter + Send + Sync + 'static> ExecAdapterCapabilityExecutor<C> {
    pub fn new(
        store: Arc<C>,
        registry: Registry,
        invariant_id: impl Into<String>,
        module_id: impl Into<String>,
        module_version: impl Into<String>,
    ) -> Self {
        Self {
            store,
            registry,
            invariant_id: invariant_id.into(),
            module_id: module_id.into(),
            module_version: module_version.into(),
            local_evidence_only: true,
            provider: Arc::new(UnconfiguredProviderClient),
        }
    }

    /// Attach a concrete external provider client to invoke after `arkhe_exec_adapter::admit`.
    pub fn with_provider(mut self, provider: Arc<dyn ExternalProviderClient>) -> Self {
        self.local_evidence_only = false;
        self.provider = provider;
        self
    }

    /// Default host executor configured with `NoDirectIdentifier` deterministic invariant
    /// restricted to local evidence admission unless an external provider is attached.
    pub fn default_with_store(store: Arc<C>) -> Self {
        Self::new(
            store,
            Registry::new().with(Box::new(NoDirectIdentifier)),
            "invariant.no-direct-identifier",
            "arkhe-exec-adapter-host",
            env!("CARGO_PKG_VERSION"),
        )
    }

    /// Production host executor restricted strictly to local evidence admission.
    /// Rejects external effect intents (`Classification::Protected`), requiring
    /// them to be enqueued to the isolated broker daemon via `PgBrokerDispatchEnqueue`.
    pub fn local_evidence_only_with_store(store: Arc<C>) -> Self {
        Self::default_with_store(store).with_local_evidence_only(true)
    }

    pub fn with_local_evidence_only(mut self, local_only: bool) -> Self {
        self.local_evidence_only = local_only;
        self
    }

    /// Build the default host executor wired to external providers loaded from
    /// `ARKHE_EXEC_PROVIDERS_PATH` or `ARKHE_EXEC_PROVIDERS_JSON` (failing closed
    /// on dispatch if unconfigured).
    pub fn from_env_with_store(store: Arc<C>) -> Result<Self, String> {
        let provider = load_provider_client_from_env()?;
        Ok(Self::default_with_store(store).with_provider(provider))
    }

    /// Returns the default `InvariantProfile` matching [`Self::default_with_store`].
    pub fn default_profile() -> InvariantProfile {
        InvariantProfile {
            policy_id: "exec-adapter-canonical-v1".into(),
            version: 1,
            allowed: vec![(
                arkhe_core::work::WorkIntentType::Publish,
                "invariant.no-direct-identifier".into(),
            )],
        }
    }
}

#[async_trait]
impl<C: EvidenceCommitter + Send + Sync + 'static> AsyncCapabilityExecutor
    for ExecAdapterCapabilityExecutor<C>
{
    async fn execute(&self, intent: &WorkIntent) -> Result<Vec<u8>, String> {
        if self.local_evidence_only && is_external_effect_intent(&intent.intent_type) {
            return Err(format!(
                "FAIL_CLOSED: external provider not configured; ExecAdapterCapabilityExecutor is restricted to local evidence admission and external effect intent {:?} must be routed to PgBrokerDispatchEnqueue",
                intent.intent_type
            ));
        }
        let intent_digest = intent.digest();
        let operation_id = intent.operation_id();
        let operation_id_hex = operation_id.to_hex();
        let intent_type_str = format!("{:?}", intent.intent_type);
        let artifact = serde_json::to_vec(&json!({
            "intent_digest": intent_digest.to_hex(),
            "operation_id": operation_id_hex,
            "intent_type": intent_type_str,
            "target": intent.target.to_hex(),
            "parameters_digest": intent.parameters_digest.to_hex(),
        }))
        .map_err(|e| format!("falha ao serializar artefato de execução local: {e}"))?;

        let spec = TaskSpec {
            requested_by: intent.requested_by.clone(),
            intent_type: intent.intent_type.clone(),
            target: intent.target,
            invariant_id: self.invariant_id.clone(),
            request_key: intent.request_identity.0.0.to_vec(),
            claimed_created_at: intent.claimed_created_at,
        };
        let run = RunReport {
            module_id: self.module_id.clone(),
            module_version: self.module_version.clone(),
            execution_id: format!("exec-{operation_id_hex}"),
            output: artifact,
        };

        let admission = admit(&spec, &run, &self.registry, self.store.as_ref())
            .await
            .map_err(|e| format!("exec-adapter rejeitou execução local: {}", e.reason()))?;

        if self.local_evidence_only {
            return serde_json::to_vec(&json!({
                "execution_mode": "local_artifact_admission",
                "intent_digest": intent_digest.to_hex(),
                "operation_id": operation_id_hex,
                "analysis_digest": admission.analysis_hash().to_hex(),
                "source_digest": admission.source.to_hex(),
                "output_digest": admission.output.to_hex(),
                "invariant_id": self.invariant_id,
                "module_id": self.module_id,
            }))
            .map_err(|e| format!("falha ao codificar recibo de execução local: {e}"));
        }

        let provider_request = ExternalProviderRequest {
            intent_digest: intent_digest.to_hex(),
            operation_id: operation_id_hex.clone(),
            idempotency_key: operation_id_hex.clone(),
            requested_by: intent.requested_by.clone(),
            intent_type: intent_type_str,
            target: intent.target.to_hex(),
            parameters_digest: intent.parameters_digest.to_hex(),
            analysis_digest: admission.analysis_hash().to_hex(),
            source_digest: admission.source.to_hex(),
            output_digest: admission.output.to_hex(),
            invariant_id: self.invariant_id.clone(),
            module_id: self.module_id.clone(),
        };

        let provider_receipt = self.provider.dispatch(&provider_request).await?;

        serde_json::to_vec(&json!({
            "execution_mode": "local_artifact_admission",
            "intent_digest": intent_digest.to_hex(),
            "operation_id": operation_id_hex,
            "idempotency_key": provider_request.idempotency_key,
            "analysis_digest": admission.analysis_hash().to_hex(),
            "source_digest": admission.source.to_hex(),
            "output_digest": admission.output.to_hex(),
            "invariant_id": self.invariant_id,
            "module_id": self.module_id,
            "provider_id": provider_receipt.provider_id,
            "provider_receipt_id": provider_receipt.receipt_id,
            "provider_status": provider_receipt.status,
            "provider_receipt": provider_receipt.raw,
        }))
        .map_err(|e| format!("falha ao codificar recibo de execução local: {e}"))
    }
}

/// Fenced broker enqueue executor for external/protected effects.
///
/// Holds ZERO provider credentials and ZERO broker signing keys: it solely writes
/// a deterministic [`FencedDispatchJob`] into the PostgreSQL broker queue
/// (`PgBrokerDispatchEnqueue`) to be leased and executed by the isolated
/// `arkhe-broker-daemon`.
pub struct FencedBrokerDispatchExecutor {
    queue: Arc<dyn BrokerDispatchEnqueue>,
    tenant_id: String,
    policy: PolicyBinding,
    required_channels: Vec<String>,
}

impl FencedBrokerDispatchExecutor {
    pub fn new(
        queue: Arc<dyn BrokerDispatchEnqueue>,
        tenant_id: impl Into<String>,
        policy: PolicyBinding,
        required_channels: Vec<String>,
    ) -> Self {
        Self {
            queue,
            tenant_id: tenant_id.into(),
            policy,
            required_channels,
        }
    }

    pub fn action_for_intent(intent: &WorkIntent) -> String {
        format!("{:?}", intent.intent_type)
    }
}

#[async_trait]
impl AsyncCapabilityExecutor for FencedBrokerDispatchExecutor {
    async fn execute(&self, intent: &WorkIntent) -> Result<Vec<u8>, String> {
        let intent_digest = intent.digest();
        let operation_id = intent.operation_id();
        let action = Self::action_for_intent(intent);
        let scope = self.policy.policy_id.clone();
        let authorization_ref = Digest32::blake3(
            b"AKG:RUNTIME:FENCED_DISPATCH_AUTH:v1\0",
            format!(
                "{}:{}:{}:{}",
                self.tenant_id,
                intent.requested_by,
                operation_id.to_hex(),
                self.policy.policy_digest.to_hex()
            )
            .as_bytes(),
        );
        let payload = json!({
            "intent_digest": intent_digest.to_hex(),
            "operation_id": operation_id.to_hex(),
            "intent_type": action,
            "target": intent.target.to_hex(),
            "parameters_digest": intent.parameters_digest.to_hex(),
            "claimed_created_at": intent.claimed_created_at,
        });
        let admission_digest = FencedDispatchJob::compute_admission_digest(
            &self.tenant_id,
            &intent.requested_by,
            operation_id,
            self.policy.policy_digest,
            authorization_ref,
            &action,
            &scope,
            &self.required_channels,
            &payload,
        );
        let job = FencedDispatchJob {
            tenant_id: self.tenant_id.clone(),
            requested_by: intent.requested_by.clone(),
            operation_id,
            policy_digest: self.policy.policy_digest,
            authorization_ref,
            action,
            scope,
            required_channels: self.required_channels.clone(),
            payload,
            admission_digest,
        };
        let enqueued = self.queue.enqueue(&job).await.map_err(|e| {
            format!("FAIL_CLOSED: falha ao enfileirar intenção no broker isolado: {e}")
        })?;

        serde_json::to_vec(&json!({
            "execution_mode": "fenced_broker_enqueue",
            "intent_digest": intent_digest.to_hex(),
            "operation_id": enqueued.operation_id,
            "state": enqueued.state,
            "fence": enqueued.fence,
            "authorization_ref": enqueued.authorization_ref,
            "admission_digest": enqueued.admission_digest,
        }))
        .map_err(|e| format!("falha ao codificar recibo de enfileiramento do broker: {e}"))
    }
}

/// Composite executor that strictly separates local artifact admission from
/// external/protected effect dispatch:
/// - `Classification::Proposed` -> [`ExecAdapterCapabilityExecutor`] (local only)
/// - `Classification::Protected` -> [`FencedBrokerDispatchExecutor`] (fenced broker queue)
pub struct RoutedCapabilityExecutor<C: EvidenceCommitter + Send + Sync + 'static> {
    local_executor: ExecAdapterCapabilityExecutor<C>,
    broker_executor: FencedBrokerDispatchExecutor,
}

impl<C: EvidenceCommitter + Send + Sync + 'static> RoutedCapabilityExecutor<C> {
    pub fn new(
        local_executor: ExecAdapterCapabilityExecutor<C>,
        broker_executor: FencedBrokerDispatchExecutor,
    ) -> Self {
        Self {
            local_executor,
            broker_executor,
        }
    }
}

#[async_trait]
impl<C: EvidenceCommitter + Send + Sync + 'static> AsyncCapabilityExecutor
    for RoutedCapabilityExecutor<C>
{
    async fn execute(&self, intent: &WorkIntent) -> Result<Vec<u8>, String> {
        match classify(&intent.intent_type) {
            Classification::Protected => self.broker_executor.execute(intent).await,
            _ => self.local_executor.execute(intent).await,
        }
    }
}

/// Production runtime dispatch router:
/// - External effect intents (`is_external_effect_intent`) are enqueued as fenced
///   jobs into `PgBrokerDispatchEnqueue` for execution by the isolated `arkhe-broker-daemon`.
/// - Local non-external intents are admitted locally via `ExecAdapterCapabilityExecutor`.
///
/// Holds ZERO external provider credentials and ZERO broker signing keys.
pub struct BrokerRoutedCapabilityExecutor<
    C: EvidenceCommitter + Send + Sync + 'static,
    Q: BrokerDispatchEnqueue + Send + Sync + 'static,
> {
    tenant_id: String,
    policy: PolicyBinding,
    queue: Arc<Q>,
    local_executor: Arc<ExecAdapterCapabilityExecutor<C>>,
}

impl<
        C: EvidenceCommitter + Send + Sync + 'static,
        Q: BrokerDispatchEnqueue + Send + Sync + 'static,
    > BrokerRoutedCapabilityExecutor<C, Q>
{
    pub fn new(
        tenant_id: impl Into<String>,
        policy: PolicyBinding,
        queue: Arc<Q>,
        local_executor: Arc<ExecAdapterCapabilityExecutor<C>>,
    ) -> Self {
        Self {
            tenant_id: tenant_id.into(),
            policy,
            queue,
            local_executor,
        }
    }
}

#[async_trait]
impl<
        C: EvidenceCommitter + Send + Sync + 'static,
        Q: BrokerDispatchEnqueue + Send + Sync + 'static,
    > AsyncCapabilityExecutor for BrokerRoutedCapabilityExecutor<C, Q>
{
    async fn execute(&self, intent: &WorkIntent) -> Result<Vec<u8>, String> {
        if !is_external_effect_intent(&intent.intent_type) {
            return self.local_executor.execute(intent).await;
        }

        let intent_digest = intent.digest();
        let operation_id = intent.operation_id();
        let action = intent_action_name(&intent.intent_type).to_owned();
        let scope = self.policy.policy_id.clone();
        let required_channels = vec!["Network".to_owned()];
        let payload = json!({
            "intent_digest": intent_digest.to_hex(),
            "operation_id": operation_id.to_hex(),
            "intent_type": format!("{:?}", intent.intent_type),
            "target": intent.target.to_hex(),
            "parameters_digest": intent.parameters_digest.to_hex(),
        });
        let authorization_ref = Digest32::blake3(
            b"AKG:RUNTIME:BROKER_ENQUEUE_AUTHZ:v1\0",
            &[
                intent_digest.0.as_slice(),
                self.policy.policy_digest.0.as_slice(),
            ]
            .concat(),
        );
        let admission_digest = FencedDispatchJob::compute_admission_digest(
            &self.tenant_id,
            &intent.requested_by,
            operation_id,
            self.policy.policy_digest,
            authorization_ref,
            &action,
            &scope,
            &required_channels,
            &payload,
        );
        let job = FencedDispatchJob {
            tenant_id: self.tenant_id.clone(),
            requested_by: intent.requested_by.clone(),
            operation_id,
            policy_digest: self.policy.policy_digest,
            authorization_ref,
            action,
            scope,
            required_channels,
            payload,
            admission_digest,
        };
        let enqueued = self.queue.enqueue(&job).await?;
        serde_json::to_vec(&json!({
            "dispatch_mode": "broker_enqueued",
            "operation_id": enqueued.operation_id,
            "state": enqueued.state,
            "fence": enqueued.fence,
            "authorization_ref": enqueued.authorization_ref,
            "admission_digest": enqueued.admission_digest,
        }))
        .map_err(|e| format!("failed to encode broker enqueue receipt: {e}"))
    }
}
