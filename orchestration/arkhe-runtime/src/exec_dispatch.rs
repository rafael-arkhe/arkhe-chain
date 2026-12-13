//! Host-side `AsyncCapabilityExecutor` implementations for `arkhe-runtime`.
//!
//! Security boundary:
//! - `arkhe-runtime` holds ZERO external provider credentials and ZERO broker signing keys.
//! - [`ExecAdapterCapabilityExecutor`] is strictly limited to local artifact admission
//!   (`Classification::Proposed`); any external/protected intent is rejected fail-closed.
//! - External/protected intents (`Classification::Protected`) are routed through
//!   [`FencedBrokerDispatchExecutor`] onto the fenced PostgreSQL broker queue
//!   (`PgBrokerDispatchEnqueue`) for asynchronous execution by the isolated
//!   `arkhe-broker-daemon` running under a dedicated OS UID.

use crate::control_plane::{BrokerDispatchEnqueue, FencedDispatchJob};
use arkhe_core::{evidence::EvidenceCommitter, work::WorkIntent, Digest32};
use arkhe_exec_adapter::{
    admit, invariants::NoDirectIdentifier, InvariantProfile, Registry, RunReport, TaskSpec,
};
use arkhe_governance::PolicyBinding;
use arkhe_kernel::{broker::AsyncCapabilityExecutor, classify, Classification};
use async_trait::async_trait;
use serde_json::json;
use std::sync::Arc;

/// Host-owned local-only executor backed by `arkhe-exec-adapter`.
///
/// Refuses `Classification::Protected` (external/protected) intents fail-closed so
/// external side effects can never bypass the fenced broker queue.
pub struct ExecAdapterCapabilityExecutor<C: EvidenceCommitter + Send + Sync + 'static> {
    store: Arc<C>,
    registry: Registry,
    invariant_id: String,
    module_id: String,
    module_version: String,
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
        if classify(&intent.intent_type) == Classification::Protected {
            return Err(format!(
                "FAIL_CLOSED: ExecAdapterCapabilityExecutor é restrito à admissão de artefatos locais; intenção protegida {:?} deve ser encaminhada via fila isolada do broker",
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
        .map_err(|e| format!("falha ao serializar artefato de execução local: {e}"))?;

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
            .map_err(|e| format!("exec-adapter rejeitou execução local: {}", e.reason()))?;

        serde_json::to_vec(&json!({
            "execution_mode": "local_artifact_admission",
            "intent_digest": intent_digest.to_hex(),
            "operation_id": operation_id.to_hex(),
            "analysis_digest": admission.analysis_hash().to_hex(),
            "source_digest": admission.source.to_hex(),
            "output_digest": admission.output.to_hex(),
            "invariant_id": self.invariant_id,
            "module_id": self.module_id,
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
