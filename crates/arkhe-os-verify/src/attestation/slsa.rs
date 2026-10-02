use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlsaBuilder {
    pub id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlsaBuildDefinition {
    #[serde(rename = "buildType")]
    pub build_type: String,
    #[serde(rename = "externalParameters")]
    pub external_parameters: serde_json::Value,
    #[serde(rename = "resolvedDependencies")]
    pub resolved_dependencies: Option<Vec<serde_json::Value>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlsaRunDetails {
    pub builder: SlsaBuilder,
    pub metadata: Option<HashMap<String, serde_json::Value>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlsaProvenanceV1 {
    #[serde(rename = "buildDefinition")]
    pub build_definition: SlsaBuildDefinition,
    #[serde(rename = "runDetails")]
    pub run_details: SlsaRunDetails,
}

impl SlsaProvenanceV1 {
    pub fn parse_json(val: &serde_json::Value) -> Result<Self, String> {
        let prov: SlsaProvenanceV1 = serde_json::from_value(val.clone())
            .map_err(|e| format!("Invalid SLSA provenance v1: {}", e))?;
        if prov.run_details.builder.id.is_empty() {
            return Err("SLSA builder ID cannot be empty".into());
        }
        Ok(prov)
    }
}
