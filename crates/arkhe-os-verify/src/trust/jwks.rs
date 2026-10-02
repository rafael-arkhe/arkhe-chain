use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Jwk {
    pub kty: String,
    pub kid: Option<String>,
    pub alg: Option<String>,
    pub k: Option<String>,
    pub n: Option<String>,
    pub e: Option<String>,
    pub x: Option<String>,
    pub y: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Jwks {
    pub keys: Vec<Jwk>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JwksState {
    Verified,
    Nonexistent,
}

pub struct JwksCache {
    pub issuer: String,
    pub keyset: Option<Jwks>,
}

impl JwksCache {
    pub fn new(issuer: String) -> Self {
        Self {
            issuer,
            keyset: None,
        }
    }

    pub fn load_jwks_json(&mut self, json_str: &str) -> Result<JwksState, String> {
        let jwks: Jwks = serde_json::from_str(json_str)
            .map_err(|e| format!("Invalid JWKS JSON: {}", e))?;
        if jwks.keys.is_empty() {
            self.keyset = None;
            Ok(JwksState::Nonexistent)
        } else {
            self.keyset = Some(jwks);
            Ok(JwksState::Verified)
        }
    }

    pub fn state(&self) -> JwksState {
        match &self.keyset {
            Some(j) if !j.keys.is_empty() => JwksState::Verified,
            _ => JwksState::Nonexistent,
        }
    }

    pub fn find_key(&self, kid: &str) -> Option<&Jwk> {
        self.keyset
            .as_ref()?
            .keys
            .iter()
            .find(|k| k.kid.as_deref() == Some(kid))
    }
}
