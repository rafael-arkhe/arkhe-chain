use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceDescriptor {
    pub name: Option<String>,
    pub uri: Option<String>,
    pub digest: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Statement {
    pub _type: String,
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    pub subject: Vec<ResourceDescriptor>,
    pub predicate: serde_json::Value,
}

impl Statement {
    pub fn parse_json(json_bytes: &[u8]) -> Result<Self, String> {
        let stmt: Statement = serde_json::from_slice(json_bytes)
            .map_err(|e| format!("Invalid in-toto statement: {}", e))?;
        if stmt.subject.is_empty() {
            return Err("in-toto statement has empty subject list".into());
        }
        Ok(stmt)
    }
}
