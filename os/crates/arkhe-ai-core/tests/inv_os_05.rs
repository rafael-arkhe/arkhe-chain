//! INV-OS-05: Custo excedendo orçamento bloqueia.

use std::sync::Arc;

use arkhe_ai_context::context::{Context, ContextSegment};
use arkhe_ai_core::{AiConfig, AiOrchestrator, CoreError, EchoBackend};
use arkhe_ai_routing::{
    Capability, ModelStatus, Preference, RegisteredModel, Router, RoutingRequest,
};

fn model() -> RegisteredModel {
    RegisteredModel {
        id: "m".into(),
        model_hash: "sha256:m".into(),
        status: ModelStatus::Verified,
        capabilities: vec![Capability::TextGeneration],
        cost_per_1k: 1.0,
        latency_p50_ms: 10,
    }
}

fn ctx() -> Context {
    Context::new(
        vec![ContextSegment::new("user", "hi", "did:arkhe:test")],
        1_000_000,
    )
    .unwrap()
}

#[tokio::test]
async fn inv_os_05_zero_budget_blocks() {
    let mut router = Router::new();
    router.register(model());
    let orch = AiOrchestrator::new(
        router,
        Arc::new(EchoBackend::new()),
        AiConfig {
            trust_anchor: Some("did:arkhe:a".into()),
            budget: 0.0,
        },
    );
    let req = RoutingRequest {
        capability: Capability::TextGeneration,
        max_cost: None,
        max_latency_ms: None,
        preference: Preference::Balanced,
    };
    let err = orch.infer(req, ctx()).await.unwrap_err();
    assert!(matches!(err, CoreError::InsufficientBudget { .. }));
}
