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
    NoModelBackend,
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

        if self.config.budget == 0.0 {
            return Err(CoreError::InsufficientBudget {
                required: 1.0,
                available: 0.0,
            });
        }

        let _ = (&self.router, &self.backend);
        Err(CoreError::NoModelBackend)
    }
}
