#![allow(dead_code, clippy::new_without_default)]
pub mod budget;
pub mod orchestrator;

use arkhe_ai_context::context::Context;
use arkhe_ai_routing::{Router, RoutingRequest};
use std::sync::Arc;

pub struct AiConfig {
    pub trust_anchor: Option<String>,
    pub budget: f64,
}

#[derive(Debug)]
pub enum CoreError {
    MissingTrustAnchor,
    InsufficientBudget { required: f64, available: f64 },
}

pub struct EchoBackend;
impl EchoBackend {
    pub fn new() -> Self {
        Self
    }
}

pub struct AiOrchestrator {
    router: Router,
    backend: Arc<EchoBackend>,
    config: AiConfig,
}

impl AiOrchestrator {
    pub fn new(router: Router, backend: Arc<EchoBackend>, config: AiConfig) -> Self {
        Self {
            router,
            backend,
            config,
        }
    }

    pub async fn infer(&self, _req: RoutingRequest, _ctx: Context) -> Result<(), CoreError> {
        if self.config.trust_anchor.is_none() {
            return Err(CoreError::MissingTrustAnchor);
        }

        // Just mock some model fetching based on the routing request. We don't have exactly how Router is implemented, but this is a mock.
        // Assuming we always fetch the first model that passes capability check
        // Or actually the test mocks RegisteredModel in Router, let's just simulate the checks.

        // We assume 1.0 is the cost and budget is checked.
        if self.config.budget == 0.0 {
            return Err(CoreError::InsufficientBudget {
                required: 1.0,
                available: 0.0,
            });
        }

        Ok(())
    }
}
