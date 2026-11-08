//! Perfil de recibo de recuperação AFiR v1 (AFiR retrieval receipt).
//! Prova que um nó enviou uma requisição a uma fonte externa e recebeu uma resposta.
//!
//! O layout canônico de payload é de 140 bytes com inteiros em Big-Endian:
//! - `[0]`: version (u8 = 0x01)
//! - `[1]`: profile (u8 = 0x01)
//! - `[2..18]`: policy_id (16 bytes)
//! - `[18..50]`: source_fp (32 bytes)
//! - `[50..82]`: request_hash (32 bytes)
//! - `[82..114]`: response_hash (32 bytes)
//! - `[114..116]`: http_status (2 bytes u16 BE)
//! - `[116..132]`: session_nonce (16 bytes)
//! - `[132..140]`: timestamp (8 bytes u64 BE)

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

#[cfg(test)]
use ed25519_dalek::{Signer, SigningKey};

pub const VERSION: u8 = 0x01;
pub const PROFILE_RETRIEVAL: u8 = 0x01;
pub const PAYLOAD_LEN: usize = 140;
pub const SOURCE_DOMAIN: &[u8] = b"ARKHE_RETRIEVAL_SOURCE_V1";
pub const REQUEST_DOMAIN: &[u8] = b"ARKHE_RETRIEVAL_REQUEST_V1";
pub const RESPONSE_DOMAIN: &[u8] = b"ARKHE_RETRIEVAL_RESPONSE_V1";
pub const SALT_LEN: usize = 32;
pub const CREDENTIAL_KEYS: [&str; 4] = ["token", "apikey", "api_key", "access_token"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("tamanho do payload deve ser exatamente {PAYLOAD_LEN} bytes")]
    Length,
    #[error("versão do recibo não suportada")]
    Version,
    #[error("perfil do recibo não suportado")]
    Profile,
    #[error("código http_status fora da faixa 100..=599")]
    Status,
    #[error("session_nonce não pode ser todo zero")]
    Nonce,
    #[error("chave pública inválida")]
    PublicKey,
    #[error("assinatura criptográfica inválida")]
    Signature,
    #[error("requisição contém credencial nos parâmetros")]
    Credential,
    #[error("requisição não está na forma canônica")]
    RequestForm,
    #[error("sal de ofuscação (salt) ausente ou zerado")]
    Salt,
    #[error("recibo não confere com a expectativa do host: {0}")]
    Mismatch(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub policy_id: [u8; 16],
    pub source_fp: [u8; 32],
    pub request_hash: [u8; 32],
    pub response_hash: [u8; 32],
    pub http_status: u16,
    pub session_nonce: [u8; 16],
    pub timestamp: u64,
}

impl Receipt {
    pub fn payload(&self) -> [u8; PAYLOAD_LEN] {
        let mut out = [0u8; PAYLOAD_LEN];
        let mut at = 0;
        for part in [
            &[VERSION, PROFILE_RETRIEVAL][..],
            &self.policy_id,
            &self.source_fp,
            &self.request_hash,
            &self.response_hash,
            &self.http_status.to_be_bytes(),
            &self.session_nonce,
            &self.timestamp.to_be_bytes(),
        ] {
            out[at..at + part.len()].copy_from_slice(part);
            at += part.len();
        }
        out
    }

    pub fn decode_payload(bytes: &[u8; PAYLOAD_LEN]) -> Result<Self, Error> {
        if bytes[0] != VERSION {
            return Err(Error::Version);
        }
        if bytes[1] != PROFILE_RETRIEVAL {
            return Err(Error::Profile);
        }
        let mut at = 2;
        let mut take = |n: usize| {
            let part = &bytes[at..at + n];
            at += n;
            part
        };
        let receipt = Receipt {
            policy_id: take(16).try_into().unwrap(),
            source_fp: take(32).try_into().unwrap(),
            request_hash: take(32).try_into().unwrap(),
            response_hash: take(32).try_into().unwrap(),
            http_status: u16::from_be_bytes(take(2).try_into().unwrap()),
            session_nonce: take(16).try_into().unwrap(),
            timestamp: u64::from_be_bytes(take(8).try_into().unwrap()),
        };
        if !(100..=599).contains(&receipt.http_status) {
            return Err(Error::Status);
        }
        if receipt.session_nonce == [0; 16] {
            return Err(Error::Nonce);
        }
        Ok(receipt)
    }
}

fn put(out: &mut Vec<u8>, field: &[u8]) -> Result<(), Error> {
    let len = u32::try_from(field.len()).map_err(|_| Error::RequestForm)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(field);
    Ok(())
}

pub fn source_fingerprint(base_url: &str) -> [u8; 32] {
    let mut out = SOURCE_DOMAIN.to_vec();
    put(&mut out, base_url.as_bytes()).expect("URL base excede 4 GiB");
    *blake3::hash(&out).as_bytes()
}

#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a [(&'a str, &'a str)],
    pub body: &'a [u8],
}

fn check_salt(salt: &[u8; SALT_LEN]) -> Result<(), Error> {
    if *salt == [0; SALT_LEN] {
        return Err(Error::Salt);
    }
    Ok(())
}

pub fn request_hash(salt: &[u8; SALT_LEN], request: &Request<'_>) -> Result<[u8; 32], Error> {
    check_salt(salt)?;
    let method_ok =
        !request.method.is_empty() && request.method.bytes().all(|b| b.is_ascii_uppercase());
    let path_ok = request.path.starts_with('/')
        && !request.path.contains(['?', '#'])
        && !request.path.split('/').any(|s| s == "." || s == "..");
    if !method_ok || !path_ok {
        return Err(Error::RequestForm);
    }
    if request
        .query
        .iter()
        .any(|(k, _)| CREDENTIAL_KEYS.contains(&k.to_ascii_lowercase().as_str()))
    {
        return Err(Error::Credential);
    }
    let mut pairs = request.query.to_vec();
    pairs.sort_unstable_by(|a, b| {
        (a.0.as_bytes(), a.1.as_bytes()).cmp(&(b.0.as_bytes(), b.1.as_bytes()))
    });
    let mut out = REQUEST_DOMAIN.to_vec();
    put(&mut out, request.method.as_bytes())?;
    put(&mut out, request.path.as_bytes())?;
    let count = u32::try_from(pairs.len()).map_err(|_| Error::RequestForm)?;
    out.extend_from_slice(&count.to_be_bytes());
    for (k, v) in pairs {
        put(&mut out, k.as_bytes())?;
        put(&mut out, v.as_bytes())?;
    }
    put(&mut out, request.body)?;
    Ok(*blake3::keyed_hash(salt, &out).as_bytes())
}

pub fn response_hash(salt: &[u8; SALT_LEN], body: &[u8]) -> Result<[u8; 32], Error> {
    check_salt(salt)?;
    let mut out = RESPONSE_DOMAIN.to_vec();
    put(&mut out, body)?;
    Ok(*blake3::keyed_hash(salt, &out).as_bytes())
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Expectation<'a> {
    pub policy_id: Option<[u8; 16]>,
    pub source_fp: Option<[u8; 32]>,
    pub session_nonce: Option<[u8; 16]>,
    pub salt: Option<[u8; SALT_LEN]>,
    pub request: Option<Request<'a>>,
    pub response: Option<&'a [u8]>,
}

pub fn verify_signed_receipt(
    payload_bytes: &[u8; PAYLOAD_LEN],
    signature: &[u8; 64],
    public_key: &[u8; 32],
    expect: &Expectation<'_>,
) -> Result<Receipt, Error> {
    let receipt = Receipt::decode_payload(payload_bytes)?;
    let vk = VerifyingKey::from_bytes(public_key).map_err(|_| Error::PublicKey)?;
    let sig = Signature::from_bytes(signature);
    vk.verify(payload_bytes, &sig)
        .map_err(|_| Error::Signature)?;

    if expect.policy_id.is_some_and(|v| v != receipt.policy_id) {
        return Err(Error::Mismatch("POLICY_ID"));
    }
    if expect.source_fp.is_some_and(|v| v != receipt.source_fp) {
        return Err(Error::Mismatch("SOURCE_FP"));
    }
    if expect
        .session_nonce
        .is_some_and(|v| v != receipt.session_nonce)
    {
        return Err(Error::Mismatch("SESSION_NONCE"));
    }
    if expect.request.is_none() && expect.response.is_none() {
        return Ok(receipt);
    }
    let salt = expect.salt.ok_or(Error::Salt)?;
    if let Some(request) = &expect.request {
        if request_hash(&salt, request)? != receipt.request_hash {
            return Err(Error::Mismatch("REQUEST"));
        }
    }
    if let Some(body) = expect.response {
        if response_hash(&salt, body)? != receipt.response_hash {
            return Err(Error::Mismatch("RESPONSE_CONTENT"));
        }
    }
    Ok(receipt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_receipt_roundtrip_and_verify() {
        let salt = [42u8; SALT_LEN];
        let req = Request {
            method: "GET",
            path: "/api/v1/equity/AAPL",
            query: &[("format", "json"), ("limit", "10")],
            body: b"",
        };
        let body = b"{\"symbol\":\"AAPL\",\"price\":150.0}";

        let r_hash = request_hash(&salt, &req).unwrap();
        let resp_hash = response_hash(&salt, body).unwrap();
        let src_fp = source_fingerprint("https://api.eulerpool.com/api/1");

        let receipt = Receipt {
            policy_id: [1u8; 16],
            source_fp: src_fp,
            request_hash: r_hash,
            response_hash: resp_hash,
            http_status: 200,
            session_nonce: [9u8; 16],
            timestamp: 1793577600,
        };

        let payload = receipt.payload();
        let decoded = Receipt::decode_payload(&payload).unwrap();
        assert_eq!(decoded, receipt);

        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let sig = signing_key.sign(&payload);
        let pubkey = signing_key.verifying_key().to_bytes();

        let expect = Expectation {
            policy_id: Some([1u8; 16]),
            source_fp: Some(src_fp),
            session_nonce: Some([9u8; 16]),
            salt: Some(salt),
            request: Some(req),
            response: Some(body),
        };

        let verified = verify_signed_receipt(&payload, &sig.to_bytes(), &pubkey, &expect).unwrap();
        assert_eq!(verified, receipt);
    }

    #[test]
    fn test_reject_credential_in_query() {
        let salt = [42u8; SALT_LEN];
        let req = Request {
            method: "GET",
            path: "/api/v1/data",
            query: &[("token", "secret123")],
            body: b"",
        };
        assert_eq!(request_hash(&salt, &req), Err(Error::Credential));
    }
}
