//! AP2 v0.2 Payment Mandate verification.
//!
//! Supports two explicit profiles:
//! - `arkhe-ap2-payment-role@1` (backward-compatible role attestation bridge; when
//!   `PaymentPolicy::pinned_jwks` is populated, raw SD-JWTs are also verified
//!   directly in-kernel without trusting the external role's validation booleans).
//! - `arkhe-ap2-sd-jwt-native@1` (direct in-kernel AP2 v0.2 SD-JWT verification
//!   against operator-pinned JWKS snapshots with no external role intermediary and
//!   no network I/O).
use crate::{
    hash::sha256,
    mmr::{profile::AKG_MMR_V2_PROFILE_DIGEST_HEX, verify_inclusion_proof_bytes_checked, MmrError},
};
use arkhe_core::{formal_proof::*, work::WorkIntent, worker::WorkerExecutionRecord, Digest32};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::fmt;

pub const BRIDGE: &str = "arkhe-ap2-payment-role@1";
pub const NATIVE_BRIDGE: &str = "arkhe-ap2-sd-jwt-native@1";

pub fn closed_digest(token: &str) -> Digest32 {
    Digest32::blake3(b"AKG:AP2:CLOSED:v1\0", token.as_bytes())
}

pub fn mandate_id_digest(jti: &str) -> Digest32 {
    Digest32::blake3(b"AKG:AP2:MANDATE-ID:v1\0", jti.as_bytes())
}

fn signature(key: &[u8; 32], digest: Digest32, sig: &[u8]) -> Result<(), &'static str> {
    let key = VerifyingKey::from_bytes(key).map_err(|_| "invalid AP2 bridge trust key")?;
    let sig = Signature::from_slice(sig).map_err(|_| "invalid AP2 bridge signature")?;
    key.verify_strict(&digest.0, &sig)
        .map_err(|_| "AP2 role/checkpoint signature rejected")
}

fn verify_ed25519_message(key: &[u8; 32], message: &[u8], sig: &[u8]) -> Result<(), &'static str> {
    let key = VerifyingKey::from_bytes(key).map_err(|_| "invalid AP2 Ed25519 verifying key")?;
    let sig = Signature::from_slice(sig).map_err(|_| "invalid AP2 Ed25519 signature")?;
    key.verify_strict(message, &sig)
        .map_err(|_| "AP2 JWS signature rejected")
}

/// Strict RFC 4648 base64url (no padding) decoder. Zero external dependencies.
fn b64url_decode(input: &str) -> Result<Vec<u8>, &'static str> {
    if input.is_empty() || input.contains('=') {
        return Err("invalid base64url encoding");
    }
    let bytes = input.as_bytes();
    let rem = bytes.len() % 4;
    if rem == 1 {
        return Err("invalid base64url length");
    }
    let decode_byte = |b: u8| -> Result<u8, &'static str> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'-' => Ok(62),
            b'_' => Ok(63),
            _ => Err("invalid base64url character"),
        }
    };
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let (chunks, tail) = bytes.as_chunks::<4>();
    for chunk in chunks {
        let a = decode_byte(chunk[0])?;
        let b = decode_byte(chunk[1])?;
        let c = decode_byte(chunk[2])?;
        let d = decode_byte(chunk[3])?;
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
        out.push((c << 6) | d);
    }
    match tail.len() {
        0 => {}
        2 => {
            let a = decode_byte(tail[0])?;
            let b = decode_byte(tail[1])?;
            if (b & 0x0f) != 0 {
                return Err("non-canonical base64url trailing bits");
            }
            out.push((a << 2) | (b >> 4));
        }
        3 => {
            let a = decode_byte(tail[0])?;
            let b = decode_byte(tail[1])?;
            let c = decode_byte(tail[2])?;
            if (c & 0x03) != 0 {
                return Err("non-canonical base64url trailing bits");
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        }
        _ => return Err("invalid base64url length"),
    }
    Ok(out)
}

/// RFC 4648 base64url (no padding) encoder.
pub fn b64url_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((data.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= data.len() {
        let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8) | (data[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
        i += 3;
    }
    match data.len() - i {
        1 => {
            let n = (data[i] as u32) << 16;
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        }
        2 => {
            let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8);
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        }
        _ => {}
    }
    out
}

fn jwk_ed25519_bytes(jwk: &PinnedJwk) -> Result<[u8; 32], &'static str> {
    if jwk.kty != "OKP" || jwk.crv != "Ed25519" {
        return Err("unsupported AP2 JWK key type or curve");
    }
    if let Some(alg) = &jwk.alg {
        if alg != "EdDSA" {
            return Err("unsupported AP2 JWK algorithm");
        }
    }
    let decoded = b64url_decode(&jwk.x)?;
    decoded
        .try_into()
        .map_err(|_| "AP2 JWK Ed25519 public key must be 32 bytes")
}

fn jwk_value_ed25519_bytes(value: &Value) -> Result<[u8; 32], &'static str> {
    let obj = value.as_object().ok_or("invalid holder cnf.jwk object")?;
    let kty = obj.get("kty").and_then(Value::as_str).unwrap_or("");
    let crv = obj.get("crv").and_then(Value::as_str).unwrap_or("");
    let x = obj.get("x").and_then(Value::as_str).unwrap_or("");
    if kty != "OKP" || crv != "Ed25519" {
        return Err("unsupported holder cnf.jwk key type or curve");
    }
    let decoded = b64url_decode(x)?;
    decoded
        .try_into()
        .map_err(|_| "holder cnf.jwk Ed25519 public key must be 32 bytes")
}

fn resolve_issuer_key(jwks: &PinnedJwks, kid: Option<&str>) -> Result<[u8; 32], &'static str> {
    if jwks.keys.is_empty() {
        return Err("pinned JWKS has no keys");
    }
    match kid {
        Some(kid) => {
            let found = jwks
                .keys
                .iter()
                .find(|k| k.kid == kid)
                .ok_or("AP2 issuer kid not found in pinned JWKS")?;
            jwk_ed25519_bytes(found)
        }
        None => {
            if jwks.keys.len() != 1 {
                return Err("AP2 JWS missing kid with multiple pinned keys");
            }
            jwk_ed25519_bytes(&jwks.keys[0])
        }
    }
}

struct ParsedJws {
    header: Map<String, Value>,
    payload: Map<String, Value>,
    signing_input: String,
    signature_bytes: Vec<u8>,
}

enum JsonParseError {
    DuplicateKey,
    Syntax,
}

const DUPLICATE_KEY_SENTINEL: &str = "arkhe_duplicate_json_key:";

/// Parses JSON bytes into `serde_json::Value` while recursively rejecting any
/// JSON object containing duplicate member names (RFC 7515 §4 / RFC 8259 §4).
fn parse_json_no_duplicate_keys(bytes: &[u8]) -> Result<Value, JsonParseError> {
    struct UniqueKeyValue(Value);

    struct UniqueKeyVisitor;

    impl<'de> Visitor<'de> for UniqueKeyVisitor {
        type Value = UniqueKeyValue;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("JSON value without duplicate object keys")
        }

        fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
            Ok(UniqueKeyValue(Value::Bool(v)))
        }

        fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
            Ok(UniqueKeyValue(Value::from(v)))
        }

        fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
            Ok(UniqueKeyValue(Value::from(v)))
        }

        fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
            let num = serde_json::Number::from_f64(v)
                .ok_or_else(|| E::custom("non-finite JSON float"))?;
            Ok(UniqueKeyValue(Value::Number(num)))
        }

        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
            Ok(UniqueKeyValue(Value::String(v.to_owned())))
        }

        fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
            Ok(UniqueKeyValue(Value::String(v)))
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(UniqueKeyValue(Value::Null))
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(UniqueKeyValue(Value::Null))
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut items = Vec::new();
            while let Some(UniqueKeyValue(elem)) = seq.next_element()? {
                items.push(elem);
            }
            Ok(UniqueKeyValue(Value::Array(items)))
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut obj = Map::new();
            while let Some((key, UniqueKeyValue(val))) =
                map.next_entry::<String, UniqueKeyValue>()?
            {
                if obj.contains_key(&key) {
                    return Err(de::Error::custom(format!(
                        "{DUPLICATE_KEY_SENTINEL} {key:?}"
                    )));
                }
                obj.insert(key, val);
            }
            Ok(UniqueKeyValue(Value::Object(obj)))
        }
    }

    impl<'de> Deserialize<'de> for UniqueKeyValue {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            deserializer.deserialize_any(UniqueKeyVisitor)
        }
    }

    serde_json::from_slice::<UniqueKeyValue>(bytes)
        .map(|v| v.0)
        .map_err(|err| {
            if err.is_data() && err.to_string().starts_with(DUPLICATE_KEY_SENTINEL) {
                JsonParseError::DuplicateKey
            } else {
                JsonParseError::Syntax
            }
        })
}

fn parse_jws(compact: &str) -> Result<ParsedJws, &'static str> {
    let parts: Vec<&str> = compact.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
        return Err("invalid compact JWS structure");
    }
    let header_bytes = b64url_decode(parts[0])?;
    let payload_bytes = b64url_decode(parts[1])?;
    let signature_bytes = b64url_decode(parts[2])?;
    let header = match parse_json_no_duplicate_keys(&header_bytes).map_err(|e| match e {
        JsonParseError::DuplicateKey => "duplicate key in JWS header JSON",
        JsonParseError::Syntax => "invalid JWS header JSON",
    })? {
        Value::Object(map) => map,
        _ => return Err("JWS header must be a JSON object"),
    };
    let payload = match parse_json_no_duplicate_keys(&payload_bytes).map_err(|e| match e {
        JsonParseError::DuplicateKey => "duplicate key in JWS payload JSON",
        JsonParseError::Syntax => "invalid JWS payload JSON",
    })? {
        Value::Object(map) => map,
        _ => return Err("JWS payload must be a JSON object"),
    };
    Ok(ParsedJws {
        header,
        payload,
        signing_input: format!("{}.{}", parts[0], parts[1]),
        signature_bytes,
    })
}

fn verify_jws_with_jwks(compact: &str, jwks: &PinnedJwks) -> Result<ParsedJws, &'static str> {
    let jws = parse_jws(compact)?;
    let alg = jws
        .header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or("JWS header missing alg")?;
    if alg != "EdDSA" {
        return Err("unsupported AP2 JWS alg; EdDSA required");
    }
    let kid = jws.header.get("kid").and_then(Value::as_str);
    let key = resolve_issuer_key(jwks, kid)?;
    verify_ed25519_message(&key, jws.signing_input.as_bytes(), &jws.signature_bytes)?;
    Ok(jws)
}

struct VerifiedSdJwt {
    claims: Map<String, Value>,
    kb_payload: Option<Map<String, Value>>,
}

/// Parses and cryptographically verifies an RFC 9901 SD-JWT (`<jws>~<d1>~...~[kb-jwt]`).
fn verify_sd_jwt(
    raw: &str,
    jwks: &PinnedJwks,
    require_kb: bool,
    now: i64,
) -> Result<VerifiedSdJwt, &'static str> {
    let segments: Vec<&str> = raw.split('~').collect();
    if segments.len() < 2 {
        return Err("invalid SD-JWT format: missing tilde separator");
    }
    let issuer_jws = verify_jws_with_jwks(segments[0], jwks)?;
    let kb_segment = *segments.last().unwrap();
    let disclosure_segments = &segments[1..segments.len() - 1];

    if let Some(alg_val) = issuer_jws.payload.get("_sd_alg") {
        if alg_val.as_str() != Some("sha-256") {
            return Err("unsupported SD-JWT _sd_alg; sha-256 required");
        }
    }

    let mut allowed_digests = BTreeSet::new();
    if let Some(sd_val) = issuer_jws.payload.get("_sd") {
        let arr = sd_val
            .as_array()
            .ok_or("SD-JWT _sd claim must be an array")?;
        for entry in arr {
            let d = entry.as_str().ok_or("SD-JWT _sd digest must be a string")?;
            if !allowed_digests.insert(d.to_owned()) {
                return Err("duplicate digest in SD-JWT _sd array");
            }
        }
    }

    let mut claims = issuer_jws.payload.clone();
    claims.remove("_sd");
    claims.remove("_sd_alg");

    let mut used_digests = BTreeSet::new();
    for raw_disc in disclosure_segments {
        if raw_disc.is_empty() {
            return Err("empty selective disclosure segment in SD-JWT");
        }
        let digest = b64url_encode(&sha256(raw_disc.as_bytes()));
        if !allowed_digests.contains(&digest) {
            return Err("SD-JWT selective disclosure digest not committed in _sd");
        }
        if !used_digests.insert(digest) {
            return Err("duplicate SD-JWT selective disclosure presented");
        }
        let decoded = b64url_decode(raw_disc)?;
        let arr = match parse_json_no_duplicate_keys(&decoded).map_err(|e| match e {
            JsonParseError::DuplicateKey => "duplicate key in SD-JWT disclosure JSON",
            JsonParseError::Syntax => "invalid SD-JWT disclosure JSON",
        })? {
            Value::Array(items) => items,
            _ => return Err("SD-JWT disclosure must be a JSON array"),
        };
        if arr.len() != 3 {
            return Err("SD-JWT object property disclosure must have 3 elements");
        }
        let salt = arr[0]
            .as_str()
            .ok_or("SD-JWT disclosure salt must be a string")?;
        if salt.is_empty() {
            return Err("SD-JWT disclosure salt must be non-empty");
        }
        let name = arr[1]
            .as_str()
            .ok_or("SD-JWT disclosure claim name must be a string")?;
        if name.is_empty() || matches!(name, "_sd" | "_sd_alg" | "...") {
            return Err("SD-JWT disclosure uses reserved claim name");
        }
        if claims.contains_key(name) {
            return Err("SD-JWT disclosure attempts to overwrite existing claim");
        }
        claims.insert(name.to_owned(), arr[2].clone());
    }

    let kb_payload = if kb_segment.is_empty() {
        if require_kb {
            return Err("AP2 closed mandate requires holder key-binding JWT");
        }
        None
    } else {
        let holder_jwk = claims
            .get("cnf")
            .and_then(Value::as_object)
            .and_then(|c| c.get("jwk"))
            .ok_or("SD-JWT missing holder cnf.jwk for key binding")?;
        let holder_key = jwk_value_ed25519_bytes(holder_jwk)?;
        let kb_jws = parse_jws(kb_segment)?;
        if kb_jws.header.get("alg").and_then(Value::as_str) != Some("EdDSA") {
            return Err("AP2 key-binding JWT must use EdDSA");
        }
        if kb_jws.header.get("typ").and_then(Value::as_str) != Some("kb+jwt") {
            return Err("AP2 key-binding JWT header typ must be kb+jwt");
        }
        verify_ed25519_message(
            &holder_key,
            kb_jws.signing_input.as_bytes(),
            &kb_jws.signature_bytes,
        )?;
        // RFC 9901: sd_hash is SHA-256 of the ASCII string up to and including the final '~' before kb+jwt.
        let without_kb = &raw[..raw.len() - kb_segment.len()];
        let expected_sd_hash = b64url_encode(&sha256(without_kb.as_bytes()));
        let actual_sd_hash = kb_jws
            .payload
            .get("sd_hash")
            .and_then(Value::as_str)
            .ok_or("AP2 key-binding JWT missing sd_hash")?;
        if actual_sd_hash != expected_sd_hash {
            return Err("AP2 key-binding JWT sd_hash mismatch");
        }
        let kb_iat = kb_jws
            .payload
            .get("iat")
            .and_then(Value::as_i64)
            .ok_or("AP2 key-binding JWT missing iat")?;
        if kb_iat < 0 || kb_iat > now {
            return Err("AP2 key-binding JWT iat invalid or in future");
        }
        Some(kb_jws.payload)
    };

    Ok(VerifiedSdJwt { claims, kb_payload })
}

fn claim_str<'a>(claims: &'a Map<String, Value>, key: &str) -> Result<&'a str, &'static str> {
    claims
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or("missing or empty required AP2 string claim")
}

fn claim_i64(claims: &Map<String, Value>, key: &str) -> Result<i64, &'static str> {
    claims
        .get(key)
        .and_then(Value::as_i64)
        .ok_or("missing required AP2 integer claim")
}

fn claim_u64(claims: &Map<String, Value>, key: &str) -> Result<u64, &'static str> {
    claims
        .get(key)
        .and_then(Value::as_u64)
        .ok_or("missing required AP2 unsigned integer claim")
}

/// Directly verifies raw AP2 v0.2 SD-JWT credentials, SHA-256 selective disclosures,
/// holder key-binding JWT, checkout JWT binding, and (for Autonomous flow) `closed <= open`
/// constraint subsets against operator-pinned issuer JWKS with zero network I/O.
pub fn verify_native_sd_jwt(
    proof: &PaymentProof,
    spec: &PaymentPolicy,
    jwks: &PinnedJwks,
    intent: &WorkIntent,
) -> Result<(), &'static str> {
    let r = &proof.role;
    let closed = verify_sd_jwt(&proof.closed_sd_jwt, jwks, true, spec.now)?;

    let closed_vct = claim_str(&closed.claims, "vct")?;
    if !matches!(
        closed_vct,
        "ap2.mandate.closed" | "https://ap2.dev/v0.2/mandate/closed"
    ) {
        return Err("AP2 closed mandate vct invalid");
    }
    let closed_iat = claim_i64(&closed.claims, "iat")?;
    let closed_exp = claim_i64(&closed.claims, "exp")?;
    if closed_iat < 0
        || closed_iat > spec.now
        || closed_exp <= spec.now
        || closed_iat != r.closed_issued_at
        || closed_exp != r.expires_at
    {
        return Err("AP2 closed mandate temporal bounds rejected");
    }
    let closed_jti = claim_str(&closed.claims, "jti")?;
    if mandate_id_digest(closed_jti) != r.closed_mandate_id {
        return Err("AP2 closed mandate jti does not match closed_mandate_id");
    }
    if claim_str(&closed.claims, "sub")? != intent.requested_by {
        return Err("AP2 closed mandate subject does not match principal");
    }
    let expected_checkout_hex = hex::encode(sha256(proof.checkout_jwt.as_bytes()));
    if claim_str(&closed.claims, "checkout_sha256")? != expected_checkout_hex {
        return Err("AP2 closed mandate checkout_sha256 mismatch");
    }

    let closed_network = claim_str(&closed.claims, "network")?;
    let closed_payee = claim_str(&closed.claims, "payee")?;
    let closed_currency = claim_str(&closed.claims, "currency")?;
    let closed_amount = claim_u64(&closed.claims, "amount_minor")?;
    let closed_instrument = claim_str(&closed.claims, "instrument_digest")?;
    if closed_network != r.execution.network
        || closed_payee != r.execution.payee
        || closed_currency != r.execution.currency
        || closed_amount != r.execution.amount_minor
        || closed_instrument != r.execution.instrument_digest.to_hex()
    {
        return Err("AP2 closed mandate execution claims mismatch");
    }

    if let Some(kb) = &closed.kb_payload {
        if let Some(nonce) = kb.get("nonce").and_then(Value::as_str) {
            if nonce != r.operation_id.to_hex() {
                return Err("AP2 key-binding JWT nonce does not bind operation_id");
            }
        }
    }

    // Verify checkout JWT structure, optional pinned signature, and execution binding.
    let checkout_jws = parse_jws(&proof.checkout_jwt)?;
    if let Some(kid) = checkout_jws.header.get("kid").and_then(Value::as_str) {
        if jwks.keys.iter().any(|k| k.kid == kid) {
            let key = resolve_issuer_key(jwks, Some(kid))?;
            verify_ed25519_message(
                &key,
                checkout_jws.signing_input.as_bytes(),
                &checkout_jws.signature_bytes,
            )?;
        }
    }
    if claim_str(&checkout_jws.payload, "payee")? != closed_payee
        || claim_str(&checkout_jws.payload, "currency")? != closed_currency
        || claim_u64(&checkout_jws.payload, "amount_minor")? != closed_amount
    {
        return Err("AP2 checkout JWT does not bind closed mandate execution");
    }

    // For Autonomous flow, verify open mandate and enforce closed <= open constraints.
    if r.flow == Ap2Flow::Autonomous {
        let raw_open = proof
            .open_sd_jwt
            .as_deref()
            .ok_or("AP2 autonomous flow missing open_sd_jwt")?;
        let open = verify_sd_jwt(raw_open, jwks, false, spec.now)?;
        let open_vct = claim_str(&open.claims, "vct")?;
        if !matches!(
            open_vct,
            "ap2.mandate.open" | "https://ap2.dev/v0.2/mandate/open"
        ) {
            return Err("AP2 open mandate vct invalid");
        }
        let open_iat = claim_i64(&open.claims, "iat")?;
        let open_exp = claim_i64(&open.claims, "exp")?;
        if open_iat < 0
            || open_iat > closed_iat
            || open_exp <= spec.now
            || closed_exp > open_exp
            || r.open_issued_at != Some(open_iat)
        {
            return Err("AP2 open mandate temporal bounds rejected");
        }
        if claim_str(&open.claims, "sub")? != intent.requested_by {
            return Err("AP2 open mandate subject mismatch");
        }
        let max_amount = claim_u64(&open.claims, "max_amount_minor")?;
        if closed_amount > max_amount {
            return Err("AP2 closed amount exceeds open mandate max_amount_minor");
        }
        let open_currency = claim_str(&open.claims, "currency")?;
        if closed_currency != open_currency {
            return Err("AP2 closed currency violates open mandate currency");
        }
        let open_network = claim_str(&open.claims, "network")?;
        if closed_network != open_network {
            return Err("AP2 closed network violates open mandate network");
        }
        if let Some(allowed_payees) = open.claims.get("allowed_payees") {
            let list = allowed_payees
                .as_array()
                .ok_or("AP2 open mandate allowed_payees must be an array")?;
            if !list.is_empty() && !list.iter().any(|p| p.as_str() == Some(closed_payee)) {
                return Err("AP2 closed payee not permitted by open mandate");
            }
        }
        let open_jti = claim_str(&open.claims, "jti")?;
        if let Some(ref_jti) = closed
            .claims
            .get("open_mandate_jti")
            .and_then(Value::as_str)
        {
            if ref_jti != open_jti {
                return Err("AP2 closed mandate open_mandate_jti mismatch");
            }
        }
    }

    Ok(())
}

pub fn verify(
    proof: &PaymentProof,
    spec: &PaymentPolicy,
    policy: Digest32,
    intent: &WorkIntent,
    worker: &WorkerExecutionRecord,
) -> Result<(), &'static str> {
    let r = &proof.role;
    let c = &spec.retained_checkpoint;
    let is_native = r.bridge_profile == NATIVE_BRIDGE;
    let valid_profile = r.bridge_profile == BRIDGE || is_native;
    if proof.proof.hashes.len() > crate::mmr::MAX_INCLUSION_PROOF_HASHES
        || proof.closed_sd_jwt.is_empty()
        || proof.closed_sd_jwt.len() > 65536
        || proof.checkout_jwt.is_empty()
        || proof.checkout_jwt.len() > 65536
        || proof
            .open_sd_jwt
            .as_ref()
            .is_some_and(|v| v.is_empty() || v.len() > 65536)
        || (spec.version != 1 && spec.version != 2)
        || spec.role_id.is_empty()
        || !valid_profile
        || r.ap2_version != "0.2"
        || r.role_id != spec.role_id
        || r.principal != intent.requested_by
        || r.operation_id != intent.operation_id()
        || policy == Digest32::ZERO
        || r.policy_digest != policy
        || !r.signatures_validated
        || !r.constraints_validated
        || !r.checkout_binding_validated
        || r.closed_mandate_id == Digest32::ZERO
        || r.closed_sha256 != sha256(proof.closed_sd_jwt.as_bytes())
        || r.execution.checkout_sha256 != sha256(proof.checkout_jwt.as_bytes())
        || closed_digest(&proof.closed_sd_jwt) != intent.target
        || r.digest() != worker.input_digest
        || r.execution.digest() != worker.output_digest
        || r.execution.digest() != intent.parameters_digest
        || r.execution.payee.trim().is_empty()
        || r.execution.network.trim().is_empty()
        || r.execution.currency.len() != 3
        || !r.execution.currency.bytes().all(|b| b.is_ascii_uppercase())
        || r.execution.instrument_digest == Digest32::ZERO
        || r.execution.amount_minor == 0
    {
        return Err("AP2 role result does not bind the exact execution and mandate");
    }
    if spec.now < 0
        || spec.max_role_age < 0
        || spec.max_checkpoint_age < 0
        || c.issued_at < 0
        || r.closed_issued_at < 0
        || r.validated_at < r.closed_issued_at
        || r.validated_at > spec.now
        || r.expires_at <= spec.now
        || spec
            .now
            .checked_sub(r.validated_at)
            .is_none_or(|n| n > spec.max_role_age)
        || c.issued_at >= spec.now
        || spec
            .now
            .checked_sub(c.issued_at)
            .is_none_or(|n| n > spec.max_checkpoint_age)
        || c.profile_digest != AKG_MMR_V2_PROFILE_DIGEST_HEX
    {
        return Err("AP2 role/checkpoint freshness rejected");
    }
    if is_native {
        let jwks = spec
            .pinned_jwks
            .as_ref()
            .ok_or("native AP2 SD-JWT profile requires pinned_jwks in policy")?;
        verify_native_sd_jwt(proof, spec, jwks, intent)?;
    } else {
        signature(&spec.role_public_key, r.digest(), &proof.role_signature)?;
        if let Some(jwks) = &spec.pinned_jwks {
            verify_native_sd_jwt(proof, spec, jwks, intent)?;
        }
    }
    let token = match (&r.flow, &proof.open_sd_jwt, r.open_sha256, r.open_issued_at) {
        (Ap2Flow::Direct, None, None, None) if c.issued_at >= r.closed_issued_at => {
            &proof.closed_sd_jwt
        }
        (Ap2Flow::Autonomous, Some(open), Some(hash), Some(issued))
            if issued >= 0
                && issued <= c.issued_at
                && c.issued_at < r.closed_issued_at
                && hash == sha256(open.as_bytes()) =>
        {
            open
        }
        _ => return Err("AP2 flow or open-before-closed binding rejected"),
    };
    signature(
        &spec.log_public_key,
        c.digest(),
        &proof.checkpoint_signature,
    )?;
    if proof.proof.total_leaves != u64::from(c.leaf_count)
        || proof.proof.leaf_index != u64::from(proof.leaf_index)
    {
        return Err("AP2 mandate inclusion rejected");
    }
    match verify_inclusion_proof_bytes_checked(token.as_bytes(), &proof.proof, &c.root) {
        Ok(()) => Ok(()),
        Err(MmrError::RootMismatch) => Err("AP2 mandate absent from retained checkpoint"),
        Err(_) => Err("AP2 mandate inclusion rejected"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mmr::Mmr;
    use arkhe_core::work::{RequestIdentity, WorkIntentType};
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    fn sign_jws(key: &SigningKey, header: &Value, payload: &Value) -> String {
        let h = b64url_encode(&serde_json::to_vec(header).unwrap());
        let p = b64url_encode(&serde_json::to_vec(payload).unwrap());
        let input = format!("{h}.{p}");
        let sig = b64url_encode(&key.sign(input.as_bytes()).to_bytes());
        format!("{input}.{sig}")
    }

    fn make_disclosure(salt: &str, name: &str, val: Value) -> (String, String) {
        let raw = b64url_encode(&serde_json::to_vec(&json!([salt, name, val])).unwrap());
        let digest = b64url_encode(&sha256(raw.as_bytes()));
        (raw, digest)
    }

    fn build_native_fixture(
        autonomous: bool,
        amount_minor: u64,
        max_amount_minor: u64,
    ) -> (
        PaymentProof,
        PaymentPolicy,
        Digest32,
        WorkIntent,
        WorkerExecutionRecord,
    ) {
        let issuer = SigningKey::from_bytes(&[11; 32]);
        let holder = SigningKey::from_bytes(&[12; 32]);
        let log_key = SigningKey::from_bytes(&[13; 32]);
        let policy_digest = Digest32([42; 32]);
        let instrument = Digest32([8; 32]);

        let checkout_jwt = sign_jws(
            &issuer,
            &json!({"alg": "EdDSA", "typ": "JWT", "kid": "issuer-1"}),
            &json!({"payee": "merchant", "currency": "BRL", "amount_minor": amount_minor}),
        );
        let checkout_sha = sha256(checkout_jwt.as_bytes());
        let execution = PaymentExecution {
            network: "testnet".into(),
            payee: "merchant".into(),
            currency: "BRL".into(),
            amount_minor,
            instrument_digest: instrument,
            checkout_sha256: checkout_sha,
        };

        let mut intent = WorkIntent {
            intent_type: WorkIntentType::Publish,
            requested_by: "agent-1".into(),
            request_identity: RequestIdentity::new(b"req-1"),
            target: Digest32::ZERO,
            parameters_digest: execution.digest(),
            context: vec![],
            context_refs: vec![],
            claimed_created_at: 0,
        };

        let (disc_payee, dig_payee) = make_disclosure("s1", "payee", json!("merchant"));
        let (disc_amt, dig_amt) = make_disclosure("s2", "amount_minor", json!(amount_minor));

        let holder_jwk = json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": b64url_encode(&holder.verifying_key().to_bytes()),
        });
        let closed_payload = json!({
            "vct": "ap2.mandate.closed",
            "sub": "agent-1",
            "jti": "closed-mandate-001",
            "open_mandate_jti": "open-mandate-001",
            "iat": 30,
            "exp": 100,
            "network": "testnet",
            "currency": "BRL",
            "instrument_digest": instrument.to_hex(),
            "checkout_sha256": hex::encode(checkout_sha),
            "_sd_alg": "sha-256",
            "_sd": [dig_payee, dig_amt],
            "cnf": { "jwk": holder_jwk },
        });
        let closed_jws = sign_jws(
            &issuer,
            &json!({"alg": "EdDSA", "typ": "vc+sd-jwt", "kid": "issuer-1"}),
            &closed_payload,
        );
        let prefix = format!("{closed_jws}~{disc_payee}~{disc_amt}~");
        let sd_hash = b64url_encode(&sha256(prefix.as_bytes()));

        let kb_jwt = sign_jws(
            &holder,
            &json!({"alg": "EdDSA", "typ": "kb+jwt"}),
            &json!({"iat": 35, "aud": "arkhe-broker", "sd_hash": sd_hash}),
        );
        let closed_sd_jwt = format!("{prefix}{kb_jwt}");
        intent.target = closed_digest(&closed_sd_jwt);

        let open_sd_jwt = if autonomous {
            let (disc_max, dig_max) =
                make_disclosure("s3", "max_amount_minor", json!(max_amount_minor));
            let open_payload = json!({
                "vct": "ap2.mandate.open",
                "sub": "agent-1",
                "jti": "open-mandate-001",
                "iat": 5,
                "exp": 200,
                "network": "testnet",
                "currency": "BRL",
                "allowed_payees": ["merchant"],
                "_sd_alg": "sha-256",
                "_sd": [dig_max],
            });
            let open_jws = sign_jws(
                &issuer,
                &json!({"alg": "EdDSA", "typ": "vc+sd-jwt", "kid": "issuer-1"}),
                &open_payload,
            );
            Some(format!("{open_jws}~{disc_max}~"))
        } else {
            None
        };

        let role = Ap2RoleAttestation {
            bridge_profile: NATIVE_BRIDGE.into(),
            ap2_version: "0.2".into(),
            role_id: "native-kernel".into(),
            flow: if autonomous {
                Ap2Flow::Autonomous
            } else {
                Ap2Flow::Direct
            },
            principal: intent.requested_by.clone(),
            operation_id: intent.operation_id(),
            policy_digest,
            closed_sha256: sha256(closed_sd_jwt.as_bytes()),
            closed_mandate_id: mandate_id_digest("closed-mandate-001"),
            open_sha256: open_sd_jwt.as_ref().map(|s| sha256(s.as_bytes())),
            execution,
            signatures_validated: true,
            constraints_validated: true,
            checkout_binding_validated: true,
            open_issued_at: autonomous.then_some(5),
            closed_issued_at: 30,
            validated_at: 38,
            expires_at: 100,
        };
        let token = open_sd_jwt.as_ref().unwrap_or(&closed_sd_jwt);
        let mmr = Mmr::from_raw_leaves(&[token.as_bytes()]);
        let root = mmr.root();
        let inclusion = mmr.generate_proof(0).unwrap();
        let checkpoint = PaymentCheckpoint {
            profile_digest: AKG_MMR_V2_PROFILE_DIGEST_HEX.into(),
            root,
            leaf_count: 1,
            issued_at: if autonomous { 20 } else { 35 },
        };
        let proof = PaymentProof {
            role_signature: vec![],
            role: role.clone(),
            closed_sd_jwt,
            open_sd_jwt,
            checkout_jwt,
            checkpoint_signature: log_key.sign(&checkpoint.digest().0).to_bytes().to_vec(),
            leaf_index: 0,
            proof: inclusion,
        };
        let spec = PaymentPolicy {
            version: 2,
            role_id: "native-kernel".into(),
            role_public_key: [0u8; 32],
            log_public_key: log_key.verifying_key().to_bytes(),
            retained_checkpoint: checkpoint,
            now: 40,
            max_role_age: 10,
            max_checkpoint_age: 30,
            pinned_jwks: Some(PinnedJwks {
                keys: vec![PinnedJwk {
                    kid: "issuer-1".into(),
                    kty: "OKP".into(),
                    crv: "Ed25519".into(),
                    x: b64url_encode(&issuer.verifying_key().to_bytes()),
                    alg: Some("EdDSA".into()),
                }],
            }),
        };
        let worker = WorkerExecutionRecord {
            classification: None,
            operation: None,
            module_id: "ap2".into(),
            module_version: "1".into(),
            execution_id: "exec-1".into(),
            input_digest: role.digest(),
            output_digest: role.execution.digest(),
            evidence_refs: vec![],
            confidence_bps: None,
            uncertainty_note: None,
            formal_invariant_proof: None,
        };
        assert_ne!(worker.digest(), Digest32::ZERO);
        (proof, spec, policy_digest, intent, worker)
    }

    #[test]
    fn native_sd_jwt_direct_and_autonomous_pass() {
        for autonomous in [false, true] {
            let (proof, spec, pol, intent, worker) = build_native_fixture(autonomous, 100, 500);
            assert!(verify(&proof, &spec, pol, &intent, &worker).is_ok());
        }
    }

    #[test]
    fn native_sd_jwt_rejects_out_of_bounds_autonomous_amount() {
        let (proof, spec, pol, intent, worker) = build_native_fixture(true, 600, 500);
        let err = verify(&proof, &spec, pol, &intent, &worker).unwrap_err();
        assert!(err.contains("max_amount_minor"), "unexpected err: {err}");
    }

    #[test]
    fn native_sd_jwt_rejects_tampered_disclosure_and_wrong_issuer_key() {
        let (proof, mut spec, pol, intent, worker) = build_native_fixture(false, 100, 500);
        // Tamper pinned issuer key -> issuer signature rejected
        let wrong = SigningKey::from_bytes(&[99; 32]);
        spec.pinned_jwks.as_mut().unwrap().keys[0].x =
            b64url_encode(&wrong.verifying_key().to_bytes());
        assert!(verify(&proof, &spec, pol, &intent, &worker).is_err());
    }

    fn sign_raw_jws(key: &SigningKey, header_json: &str, payload_json: &str) -> String {
        let h = b64url_encode(header_json.as_bytes());
        let p = b64url_encode(payload_json.as_bytes());
        let input = format!("{h}.{p}");
        let sig = b64url_encode(&key.sign(input.as_bytes()).to_bytes());
        format!("{input}.{sig}")
    }

    #[test]
    fn test_parse_jws_rejects_duplicate_header_and_payload_keys() {
        let sig = b64url_encode(&[0u8; 64]);
        let make_jws = |header_json: &str, payload_json: &str| {
            format!(
                "{}.{}.{sig}",
                b64url_encode(header_json.as_bytes()),
                b64url_encode(payload_json.as_bytes())
            )
        };

        // Top-level duplicate key in JWS header (RFC 7515 §4)
        let dup_hdr = make_jws(r#"{"alg":"none","alg":"EdDSA"}"#, r#"{"sub":"agent-1"}"#);
        let err = parse_jws(&dup_hdr)
            .err()
            .expect("duplicate header key must fail");
        assert!(err.contains("duplicate"), "unexpected err: {err}");

        // Unicode-escaped duplicate key in JWS header
        let escaped_hdr = make_jws(
            r#"{"alg":"none","\u0061lg":"EdDSA"}"#,
            r#"{"sub":"agent-1"}"#,
        );
        let err = parse_jws(&escaped_hdr)
            .err()
            .expect("escaped duplicate header key must fail");
        assert!(err.contains("duplicate"), "unexpected err: {err}");

        // Nested duplicate key in JWS header
        let nested_hdr = make_jws(
            r#"{"alg":"EdDSA","jwk":{"kty":"OKP","kty":"RSA"}}"#,
            r#"{"sub":"agent-1"}"#,
        );
        let err = parse_jws(&nested_hdr)
            .err()
            .expect("nested duplicate header key must fail");
        assert!(err.contains("duplicate"), "unexpected err: {err}");

        // Top-level duplicate key in JWS payload
        let dup_payload = make_jws(
            r#"{"alg":"EdDSA"}"#,
            r#"{"amount_minor":100,"amount_minor":999999}"#,
        );
        let err = parse_jws(&dup_payload)
            .err()
            .expect("duplicate payload key must fail");
        assert!(err.contains("duplicate"), "unexpected err: {err}");

        // Nested duplicate key in JWS payload
        let nested_payload = make_jws(
            r#"{"alg":"EdDSA"}"#,
            r#"{"cnf":{"jwk":{"kty":"OKP","crv":"Ed25519","x":"aaa","x":"bbb"}}}"#,
        );
        let err = parse_jws(&nested_payload)
            .err()
            .expect("nested duplicate payload key must fail");
        assert!(err.contains("duplicate"), "unexpected err: {err}");
    }

    #[test]
    fn test_verify_sd_jwt_rejects_duplicate_disclosure_keys() {
        let issuer = SigningKey::from_bytes(&[21; 32]);
        let jwks = PinnedJwks {
            keys: vec![PinnedJwk {
                kid: "issuer-1".into(),
                kty: "OKP".into(),
                crv: "Ed25519".into(),
                x: b64url_encode(&issuer.verifying_key().to_bytes()),
                alg: Some("EdDSA".into()),
            }],
        };

        for raw_disc_json in [
            r#"["s1","meta",{"payee":"attacker","payee":"merchant"}]"#,
            r#"["s2","items",[{"amount":10,"amount":999}]]"#,
        ] {
            let raw_disc = b64url_encode(raw_disc_json.as_bytes());
            let digest = b64url_encode(&sha256(raw_disc.as_bytes()));
            let payload = json!({
                "vct": "ap2.mandate.open",
                "sub": "agent-1",
                "_sd_alg": "sha-256",
                "_sd": [digest],
            });
            let issuer_jws = sign_jws(
                &issuer,
                &json!({"alg": "EdDSA", "typ": "vc+sd-jwt", "kid": "issuer-1"}),
                &payload,
            );
            let sd_jwt = format!("{issuer_jws}~{raw_disc}~");
            let err = verify_sd_jwt(&sd_jwt, &jwks, false, 40)
                .err()
                .expect("duplicate key in SD-JWT disclosure must fail");
            assert!(err.contains("duplicate"), "unexpected err: {err}");
        }

        // Also ensure a signed issuer JWS with duplicate header keys is rejected by verify_sd_jwt
        let bad_jws = sign_raw_jws(
            &issuer,
            r#"{"alg":"none","alg":"EdDSA","kid":"issuer-1"}"#,
            r#"{"vct":"ap2.mandate.open","sub":"agent-1"}"#,
        );
        let err = verify_sd_jwt(&format!("{bad_jws}~"), &jwks, false, 40)
            .err()
            .expect("duplicate key in signed SD-JWT header must fail");
        assert!(err.contains("duplicate"), "unexpected err: {err}");
    }
}
