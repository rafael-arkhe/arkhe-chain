use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DsseSignature {
    pub keyid: Option<String>,
    pub sig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DsseEnvelope {
    pub payload: String,
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    pub signatures: Vec<DsseSignature>,
}

impl DsseEnvelope {
    pub fn parse_json(json_str: &str) -> Result<Self, String> {
        let envelope: DsseEnvelope =
            serde_json::from_str(json_str).map_err(|e| format!("Invalid DSSE envelope: {}", e))?;
        if envelope.signatures.is_empty() {
            return Err("DSSE envelope contains no signatures".into());
        }
        Ok(envelope)
    }

    pub fn decoded_payload(&self) -> Result<Vec<u8>, String> {
        let mut s = self.payload.replace('-', "+").replace('_', "/");
        while s.len() % 4 != 0 {
            s.push('=');
        }
        let mut out = Vec::new();
        let mut buf = 0u32;
        let mut bits = 0;

        for &b in s.as_bytes() {
            let val = match b {
                b'A'..=b'Z' => u32::from(b - b'A'),
                b'a'..=b'z' => u32::from(b - b'a' + 26),
                b'0'..=b'9' => u32::from(b - b'0' + 52),
                b'+' => 62,
                b'/' => 63,
                b'=' | b'\r' | b'\n' | b' ' => continue,
                _ => {
                    return Err(format!(
                        "Invalid base64 char in DSSE payload: {}",
                        b as char
                    ))
                }
            };

            buf = (buf << 6) | val;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push(((buf >> bits) & 0xFF) as u8);
            }
        }
        Ok(out)
    }
}
