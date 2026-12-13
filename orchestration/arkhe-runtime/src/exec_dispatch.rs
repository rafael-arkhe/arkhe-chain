//! Host-side `AsyncCapabilityExecutor` backed by `arkhe-exec-adapter`.
//!
//! Security boundary:
//! - Credentials and execution adapters remain strictly on the host side.
//! - Cognitive modules never write directly to this executor or approve their own analysis.
//! - Every execution artifact is checked against deterministic `arkhe-exec-adapter`
//!   invariants and committed to the evidence store before returning a canonical receipt.

use crate::control_plane::{BrokerDispatchEnqueue, FencedDispatchJob};
use arkhe_core::{
    evidence::EvidenceCommitter,
    work::{WorkIntent, WorkIntentType},
    Digest32,
};
use arkhe_exec_adapter::{
    admit, invariants::NoDirectIdentifier, InvariantProfile, Registry, RunReport, TaskSpec,
};
use arkhe_governance::PolicyBinding;
use arkhe_kernel::{broker::AsyncCapabilityExecutor, classify, intent_action_name, Classification};
use async_trait::async_trait;
use serde_json::json;
use std::sync::Arc;

/// Returns `true` for work intents that trigger governed external effects and
/// must be routed to the isolated broker daemon via `PgBrokerDispatchEnqueue`.
pub fn is_external_effect_intent(intent_type: &WorkIntentType) -> bool {
    classify(intent_type) == Classification::Protected
}

/// Host-owned executor that couples local evidence admission to `arkhe-exec-adapter`.
///
/// When `local_evidence_only` is enabled (the production default in `arkhe-runtime`),
/// external effect intents are rejected so they can only be executed via
/// [`BrokerRoutedCapabilityExecutor`] and `PgBrokerDispatchEnqueue`.
pub struct ExecAdapterCapabilityExecutor<C: EvidenceCommitter + Send + Sync + 'static> {
    store: Arc<C>,
    registry: Registry,
    invariant_id: String,
    module_id: String,
    module_version: String,
    local_evidence_only: bool,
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
            local_evidence_only: false,
        }
    }

    /// Default host executor configured with `NoDirectIdentifier` deterministic invariant.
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
                "ExecAdapterCapabilityExecutor is restricted to local evidence admission; external effect intent {:?} must be routed to PgBrokerDispatchEnqueue",
                intent.intent_type
            ));
        }
        let intent_digest = intent.digest();
        let operation_id = intent.operation_id();
        let artifact = serde_json::to_vec(&json!({
            "intent_digest": intent_digest.to_hex(),
            "operation_id": operation_id.to_hex(),
            "intent_type": format!("{:?}", intent.intent_type),
            "target": intent.target.to_hex(),
            "parameters_digest": intent.parameters_digest.to_hex(),
        }))
        .map_err(|e| format!("failed to serialize execution artifact: {e}"))?;

        let spec = TaskSpec {
            requested_by: intent.requested_by.clone(),
            intent_type: intent.intent_type.clone(),
            target: intent.target,
            invariant_id: self.invariant_id.clone(),
            request_key: intent.request_identity.0 .0.to_vec(),
            claimed_created_at: intent.claimed_created_at,
        };
        let run = RunReport {
            module_id: self.module_id.clone(),
            module_version: self.module_version.clone(),
            execution_id: format!("exec-{}", operation_id.to_hex()),
            output: artifact,
        };

        let admission = admit(&spec, &run, &self.registry, self.store.as_ref())
            .await
            .map_err(|e| format!("exec-adapter rejected execution: {}", e.reason()))?;

        serde_json::to_vec(&json!({
            "intent_digest": intent_digest.to_hex(),
            "operation_id": operation_id.to_hex(),
            "analysis_digest": admission.analysis_hash().to_hex(),
            "source_digest": admission.source.to_hex(),
            "output_digest": admission.output.to_hex(),
            "invariant_id": self.invariant_id,
            "module_id": self.module_id,
        }))
        .map_err(|e| format!("failed to encode execution receipt: {e}"))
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
