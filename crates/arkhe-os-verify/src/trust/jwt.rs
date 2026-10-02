use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtHeader {
    pub alg: String,
    pub typ: Option<String>,
    pub kid: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtClaims {
    pub iss: Option<String>,
    pub sub: Option<String>,
    pub aud: Option<String>,
    pub exp: Option<u64>,
    pub nbf: Option<u64>,
    pub iat: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct JwtToken {
    pub header: JwtHeader,
    pub claims: JwtClaims,
    pub signature: Vec<u8>,
    pub raw_header_claims: String,
}

impl JwtToken {
    pub fn parse(token: &str) -> Result<Self, String> {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 {
            return Err("JWT must contain exactly 3 parts separated by dot".into());
        }

        let header_bytes = base64_url_decode(parts[0])?;
        let claims_bytes = base64_url_decode(parts[1])?;
        let signature = base64_url_decode(parts[2])?;

        let header: JwtHeader = serde_json::from_slice(&header_bytes)
            .map_err(|e| format!("Invalid JWT header: {}", e))?;
        let claims: JwtClaims = serde_json::from_slice(&claims_bytes)
            .map_err(|e| format!("Invalid JWT claims: {}", e))?;

        let raw_header_claims = format!("{}.{}", parts[0], parts[1]);

        Ok(Self {
            header,
            claims,
            signature,
            raw_header_claims,
        })
    }

    pub fn is_expired(&self, current_timestamp: u64) -> bool {
        if let Some(exp) = self.claims.exp {
            current_timestamp >= exp
        } else {
            false
        }
    }
}

fn base64_url_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut s = input.replace('-', "+").replace('_', "/");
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
            _ => return Err(format!("Invalid base64url char: {}", b as char)),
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
