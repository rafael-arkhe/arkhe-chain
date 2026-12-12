use std::sync::Arc;

use arkhe_ai_context::context::{Context, ContextSegment};
use arkhe_ai_core::{AiConfig, AiOrchestrator, CoreError, EchoBackend};
use arkhe_ai_routing::{
    Capability, ModelStatus, Preference, RegisteredModel, Router, RoutingRequest,
};

#[tokio::test]
async fn funded_request_does_not_pretend_to_run_a_model() {
    let mut router = Router::new();
    router.register(RegisteredModel {
        id: "m".into(),
        model_hash: "sha256:m".into(),
        status: ModelStatus::Verified,
        capabilities: vec![Capability::TextGeneration],
        cost_per_1k: 0.001,
        latency_p50_ms: 10,
    });
    let orch = AiOrchestrator::new(
        router,
        Arc::new(EchoBackend::new()),
        AiConfig {
            trust_anchor: Some("did:arkhe:a".into()),
            budget: 100.0,
        },
    );
    let err = orch
        .infer(
            RoutingRequest {
                capability: Capability::TextGeneration,
                max_cost: None,
                max_latency_ms: None,
                preference: Preference::Balanced,
            },
            Context::new(
                vec![ContextSegment::new("user", "hi", "did:arkhe:test")],
                1000,
            )
            .unwrap(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::NoModelBackend));
}
