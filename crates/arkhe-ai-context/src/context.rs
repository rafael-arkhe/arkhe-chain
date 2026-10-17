use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextFrame {
    pub provenance: String,
    pub payload: String,
}

pub struct ContextSegment {
    pub role: String,
    pub content: String,
    pub anchor: String,
}

impl ContextSegment {
    pub fn new(role: &str, content: &str, anchor: &str) -> Self {
        Self {
            role: role.into(),
            content: content.into(),
            anchor: anchor.into(),
        }
    }
}

pub struct Context {
    pub segments: Vec<ContextSegment>,
    pub max_tokens: usize,
}

impl Context {
    pub fn new(segments: Vec<ContextSegment>, max_tokens: usize) -> Result<Self, String> {
        Ok(Self {
            segments,
            max_tokens,
        })
    }
}
