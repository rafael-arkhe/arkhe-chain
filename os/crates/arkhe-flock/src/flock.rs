use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlockManager {
    pub nodes: Vec<String>,
}

impl Default for FlockManager {
    fn default() -> Self {
        Self::new()
    }
}

impl FlockManager {
    pub fn new() -> Self {
        Self { nodes: Vec::new() }
    }

    pub fn add_node(&mut self, node: impl Into<String>) {
        self.nodes.push(node.into());
    }
}
