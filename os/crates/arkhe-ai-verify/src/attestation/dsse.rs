// Parser DSSE envelope
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Debug)]
pub struct DsseEnvelope {
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    pub payload: String,
    pub signatures: Vec<DsseSignature>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct DsseSignature {
    pub sig: String,
    #[serde(rename = "keyid")]
    pub keyid: Option<String>,
}

pub fn parse_dsse(content: &str) -> Result<DsseEnvelope, serde_json::Error> {
    serde_json::from_str(content)
}
