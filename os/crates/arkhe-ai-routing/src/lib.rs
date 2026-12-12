pub mod router;

pub enum Capability {
    TextGeneration,
}

pub enum ModelStatus {
    Verified,
}

pub enum Preference {
    Balanced,
}

pub struct RegisteredModel {
    pub id: String,
    pub model_hash: String,
    pub status: ModelStatus,
    pub capabilities: Vec<Capability>,
    pub cost_per_1k: f64,
    pub latency_p50_ms: u64,
}

pub struct RoutingRequest {
    pub capability: Capability,
    pub max_cost: Option<f64>,
    pub max_latency_ms: Option<u64>,
    pub preference: Preference,
}

#[derive(Default)]
pub struct Router {
    pub models: Vec<RegisteredModel>,
}

impl Router {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn register(&mut self, model: RegisteredModel) {
        self.models.push(model);
    }
}
