//! Host-side `AsyncCapabilityExecutor` backed by `arkhe-exec-adapter`.
//!
//! Security boundary:
//! - Credentials and execution adapters remain strictly on the host side.
//! - Cognitive modules never write directly to this executor or approve their own analysis.
//! - Every execution artifact is checked against deterministic `arkhe-exec-adapter`
//!   invariants and committed to the evidence store before returning a canonical receipt.

use arkhe_core::{evidence::EvidenceCommitter, work::WorkIntent};
use arkhe_exec_adapter::{
    admit, invariants::NoDirectIdentifier, InvariantProfile, Registry, RunReport, TaskSpec,
};
use arkhe_kernel::broker::AsyncCapabilityExecutor;
use async_trait::async_trait;
use serde_json::json;
use std::sync::Arc;

/// Host-owned executor that couples `LiveDispatchPipeline` to `arkhe-exec-adapter`.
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
