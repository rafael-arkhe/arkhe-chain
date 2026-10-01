use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Web4Node {
    pub peer_id: String,
    pub capabilities: Vec<String>,
}

pub fn create_web4_node(id: impl Into<String>) -> Web4Node {
    Web4Node {
        peer_id: id.into(),
        capabilities: vec!["webgpu".into(), "mpc".into()],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_web4_node() {
        let node = create_web4_node("peer123");
        assert_eq!(node.peer_id, "peer123");
        assert_eq!(node.capabilities.len(), 2);
    }
}
