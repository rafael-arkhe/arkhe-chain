//! Verificador externo independente de bundles `PhotonicH5BundleV1`
//! (`arkhe-photonic-h5-bundle/v1`: Perfis `IETF-204`, `IETF-205` e `Optical-Lane-Activation`).
//!
//! Opera em isolamento estrito de TCB, sem qualquer dependência de `arkhe-kernel`,
//! `arkhe-core` ou `PhotonicFinalitySink`, utilizando exclusivamente `serde_json`,
//! `blake3` e `ed25519-dalek` para re-derivar de forma independente:
//! - o digest canônico AKG-CBOR-v1 + BLAKE3 de `OpticalCandidateAct` (16 campos);
//! - o `route_commitment` e o digest de `FinalityReceipt`;
//! - a cadência (`<= 100 ms`), frescor (`<= 100 ms`), expiração de descritor (`FRESHNESS_EXPIRED`),
//!   tripwire determinístico `PHOT-I12` (`pre-FEC BER` `< 1 década/dia`), drift de bias TFLN e
//!   limites de potência/temperatura da telemetria gNMI;
//! - a reconciliação de fingerprint de I/O (network tap) contra egresso autorizado e recibo;
//! - o encadeamento `Ring 6` + `V1` (`EvidenceEnvelope`) + âncora `H5`;
//! - o `bundle_digest_hex` e a assinatura Ed25519 estrita contra a âncora externa confiável
//!   (`--trusted-pubkey-hex` ou `--trusted-pubkey-file`), em modo estritamente *fail-closed*.

#![deny(unsafe_code)]

use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};

const PHOTONIC_H5_BUNDLE_SCHEMA: &str = "arkhe-photonic-h5-bundle/v1";
const PHOTONIC_H5_VERDICT_SCHEMA: &str = "arkhe-photonic-h5-verification-verdict/v1";

const REJECTION_TRUSTED_PUBKEY_MISSING: &str = "TRUSTED_PUBKEY_MISSING";
const REJECTION_UNTRUSTED_SIGNER_PUBKEY: &str = "UNTRUSTED_SIGNER_PUBKEY";
const REJECTION_FRESHNESS_EXPIRED: &str = "FRESHNESS_EXPIRED";
const REJECTION_IETF_PROFILE_NOT_ALLOWED: &str = "IETF_PROFILE_NOT_ALLOWED";
const REJECTION_TIMESTAMP_INCOHERENT: &str = "TIMESTAMP_INCOHERENT";
const REJECTION_INPUT_TOO_LARGE: &str = "INPUT_TOO_LARGE";

const MAX_H5_BUNDLE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_TRUSTED_PUBKEY_FILE_BYTES: u64 = 4096;

const RING6_PHOTONIC_ESCALATION_PATH: &str = "L4 -> RING 6 (R1-R9)";
const V1_H5_RECONCILIATION_ROUTE: &str = "FS -> R6 -> H5 + L5 + V1";
const V1_FINALITY_KIND: &str = "photonic.finality.v1_h5";

const IETF_204_WAVELENGTH_MIN_NM: u64 = 1260;
const IETF_204_WAVELENGTH_MAX_NM: u64 = 1625;
const GNMI_MAX_CADENCE_MS: u64 = 100;
const GNMI_MAX_AGE_NS: u64 = 100_000_000;
const MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS: u64 = 5_000_000_000;
const PHOT_I12_SECONDS_PER_DAY: u128 = 86_400;

const DOMAIN_CANDIDATE_ACT: &[u8] = b"AKG:PHOTONIC:CANDIDATE_ACT:v1\0";
const DOMAIN_ROUTE_COMMITMENT: &[u8] = b"AKG:PHOTONIC:ROUTE_COMMITMENT:v1\0";
const DOMAIN_FINALITY_RECEIPT: &[u8] = b"AKG:PHOTONIC:FINALITY_RECEIPT:v1\0";
const DOMAIN_GNMI_SAMPLE: &[u8] = b"AKG:PHOTONIC:GNMI_SAMPLE:v1\0";
const DOMAIN_IO_EGRESS: &[u8] = b"AKG:PHOTONIC:IO_EGRESS:v1\0";
const DOMAIN_IO_FINGERPRINT: &[u8] = b"AKG:PHOTONIC:IO_FINGERPRINT:v1\0";
const DOMAIN_V1_H5_EVIDENCE: &[u8] = b"AKG:PHOTONIC:V1_H5_EVIDENCE:v1\0";
const DOMAIN_H5_ANCHOR: &[u8] = b"AKG:PHOTONIC:H5_ANCHOR:v1\0";
const DOMAIN_RING6_CHAIN: &[u8] = b"AKG:PHOTONIC:RING6_CHAIN:v1\0";
const DOMAIN_H5_BUNDLE: &[u8] = b"AKG:PHOTONIC:H5_BUNDLE:v1\0";

const ALLOWED_IETF_PROFILES: &[&str] = &["IETF-204", "IETF-205", "Optical-Lane-Activation"];
const ALLOWED_ACT_TYPES: &[&str] = &[
    "ACTIVATE_OPTICAL_LINK",
    "RECONFIGURE_OPTICAL_ROUTE",
    "DEACTIVATE_OPTICAL_LINK",
];

const BUNDLE_REQUIRED_KEYS: &[&str] = &[
    "act_digest_hex",
    "bundle_digest_hex",
    "descriptor",
    "finality_receipt",
    "gnmi_evidence",
    "h5_root_hex",
    "io_fingerprint",
    "mmr_leaf_index",
    "mmr_root_hex",
    "profile",
    "public_key_hex",
    "receipt_digest_hex",
    "ring6_chain",
    "schema",
    "signature_hex",
    "v1_envelope",
];

const DESCRIPTOR_REQUIRED_KEYS: &[&str] = &[
    "act_id",
    "act_type",
    "chiplet_id",
    "data_class",
    "freshness_ns",
    "ietf_profile",
    "lane_id",
    "nonce",
    "package_id",
    "policy_epoch",
    "power_bound_mw",
    "revocation_state",
    "route",
    "tenant",
    "thermal_bound_c",
    "wavelength_nm",
];

const RECEIPT_REQUIRED_KEYS: &[&str] = &[
    "act_id",
    "handle_id",
    "issued_at_ns",
    "policy_epoch",
    "route",
    "route_commitment_hex",
    "safety_plane_epoch",
    "switch_port",
    "tenant",
    "wavelength_id",
];

const GNMI_REQUIRED_KEYS: &[&str] = &[
    "baseline_ber_e12",
    "cadence_ms",
    "hardware_fingerprint_hex",
    "max_tfln_bias_drift_mv",
    "measured_power_mw",
    "measured_temp_c",
    "observation_window_secs",
    "observed_at_now_ns",
    "pre_fec_ber_e12",
    "sample_digest_hex",
    "sampled_at_ns",
    "stream_id",
    "tfln_bias_drift_mv",
];

const IO_FP_REQUIRED_KEYS: &[&str] = &[
    "captured_at_ns",
    "egress_digest_hex",
    "fingerprint_digest_hex",
    "receipt_digest_hex",
    "route",
    "switch_port",
    "tap_id",
    "tenant",
    "wavelength_id",
];

const RING6_REQUIRED_KEYS: &[&str] = &[
    "bias_drift_status",
    "chain_digest_hex",
    "escalation_path",
    "policy_epoch",
    "prefec_ber_status",
    "reconciliation_route",
    "safety_plane_epoch",
    "verdict",
];

const V1_ENVELOPE_REQUIRED_KEYS: &[&str] = &[
    "causal_parents_hex",
    "kind",
    "payload_digest_hex",
    "policy_digest_hex",
    "record_hash_hex",
    "subject_hex",
];

// ---------------------------------------------------------------------------
// AKG-CBOR-v1 (RFC 8949 core deterministic encoding) e utilitários criptográficos
// ---------------------------------------------------------------------------

fn cbor_head(major: u8, n: u64, out: &mut Vec<u8>) {
    let base = major << 5;
    match n {
        0..=23 => out.push(base | n as u8),
        24..=255 => out.extend([base | 24, n as u8]),
        256..=65535 => {
            out.push(base | 25);
            out.extend((n as u16).to_be_bytes());
        }
        65536..=4_294_967_295 => {
            out.push(base | 26);
            out.extend((n as u32).to_be_bytes());
        }
        _ => {
            out.push(base | 27);
            out.extend(n.to_be_bytes());
        }
    }
}

/// Codifica um [`serde_json::Value`] em AKG-CBOR-v1 determinístico (RFC 8949 core).
fn akg_cbor_encode(value: &Value) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    match value {
        Value::Null => out.push(0xf6),
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::String(s) => {
            cbor_head(3, s.len() as u64, &mut out);
            out.extend_from_slice(s.as_bytes());
        }
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                cbor_head(0, u, &mut out);
            } else if let Some(i) = n.as_i64() {
                let mag = (-1i128 - i128::from(i)) as u64;
                cbor_head(1, mag, &mut out);
            } else {
                return Err("números de ponto flutuante são proibidos em AKG-CBOR-v1".to_string());
            }
        }
        Value::Array(items) => {
            cbor_head(4, items.len() as u64, &mut out);
            for item in items {
                out.extend_from_slice(&akg_cbor_encode(item)?);
            }
        }
        Value::Object(map) => {
            let mut pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(map.len());
            for (k, v) in map {
                let mut k_bytes = Vec::new();
                cbor_head(3, k.len() as u64, &mut k_bytes);
                k_bytes.extend_from_slice(k.as_bytes());
                let v_bytes = akg_cbor_encode(v)?;
                pairs.push((k_bytes, v_bytes));
            }
            pairs.sort_by(|a, b| a.0.cmp(&b.0));
            cbor_head(5, pairs.len() as u64, &mut out);
            for (k_bytes, v_bytes) in pairs {
                out.extend_from_slice(&k_bytes);
                out.extend_from_slice(&v_bytes);
            }
        }
    }
    Ok(out)
}

fn blake3_domain_hex(domain: &[u8], payload: &[u8]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(payload);
    encode_hex_lower(hasher.finalize().as_bytes())
}

fn blake3_domain_cbor_hex(domain: &[u8], value: &Value) -> Result<String, String> {
    let encoded = akg_cbor_encode(value)?;
    Ok(blake3_domain_hex(domain, &encoded))
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_lower_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(format!(
            "caractere hexadecimal minúsculo inválido: 0x{b:02x}"
        )),
    }
}

fn decode_lower_hex_exact<const N: usize>(input: &str) -> Result<[u8; N], String> {
    if input.len() != N * 2 {
        return Err(format!(
            "tamanho hexadecimal inválido: esperado {} caracteres, recebido {}",
            N * 2,
            input.len()
        ));
    }
    let bytes = input.as_bytes();
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = decode_lower_nibble(bytes[2 * i])?;
        let lo = decode_lower_nibble(bytes[2 * i + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn is_nonzero_lower_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && s.bytes().any(|b| b != b'0')
}

fn is_nonempty_clean_str(s: &str) -> bool {
    if s.trim().is_empty() {
        return false;
    }
    // Rejeita diacríticos combinantes NFD (U+0300..=U+036F) que indicam string não normalizada.
    !s.chars().any(|c| ('\u{0300}'..='\u{036f}').contains(&c))
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ---------------------------------------------------------------------------
// Scanner léxico JSON estrito contra chaves duplicadas
// ---------------------------------------------------------------------------

fn check_no_duplicate_json_keys(raw: &str) -> Result<(), String> {
    let bytes = raw.as_bytes();
    let mut pos = 0usize;
    skip_ws(bytes, &mut pos);
    scan_value(bytes, &mut pos, 0)?;
    skip_ws(bytes, &mut pos);
    if pos != bytes.len() {
        return Err("bytes excedentes após o documento JSON".to_string());
    }
    Ok(())
}

fn skip_ws(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t' | b'\r' | b'\n') {
        *pos += 1;
    }
}

fn scan_value(bytes: &[u8], pos: &mut usize, depth: usize) -> Result<(), String> {
    if depth > 64 {
        return Err("profundidade máxima de aninhamento JSON excedida".to_string());
    }
    skip_ws(bytes, pos);
    let &b = bytes
        .get(*pos)
        .ok_or_else(|| "fim inesperado do JSON".to_string())?;
    match b {
        b'{' => {
            *pos += 1;
            skip_ws(bytes, pos);
            if bytes.get(*pos) == Some(&b'}') {
                *pos += 1;
                return Ok(());
            }
            let mut seen = BTreeSet::new();
            loop {
                skip_ws(bytes, pos);
                let key = scan_string(bytes, pos)?;
                if !seen.insert(key.clone()) {
                    return Err(format!("chave JSON duplicada '{key}'"));
                }
                skip_ws(bytes, pos);
                if bytes.get(*pos) != Some(&b':') {
                    return Err("esperado ':' após chave de objeto JSON".to_string());
                }
                *pos += 1;
                scan_value(bytes, pos, depth + 1)?;
                skip_ws(bytes, pos);
                match bytes.get(*pos) {
                    Some(&b',') => *pos += 1,
                    Some(&b'}') => {
                        *pos += 1;
                        return Ok(());
                    }
                    _ => return Err("esperado ',' ou '}' em objeto JSON".to_string()),
                }
            }
        }
        b'[' => {
            *pos += 1;
            skip_ws(bytes, pos);
            if bytes.get(*pos) == Some(&b']') {
                *pos += 1;
                return Ok(());
            }
            loop {
                scan_value(bytes, pos, depth + 1)?;
                skip_ws(bytes, pos);
                match bytes.get(*pos) {
                    Some(&b',') => *pos += 1,
                    Some(&b']') => {
                        *pos += 1;
                        return Ok(());
                    }
                    _ => return Err("esperado ',' ou ']' em array JSON".to_string()),
                }
            }
        }
        b'"' => {
            let _ = scan_string(bytes, pos)?;
            Ok(())
        }
        b't' => expect_literal(bytes, pos, b"true"),
        b'f' => expect_literal(bytes, pos, b"false"),
        b'n' => expect_literal(bytes, pos, b"null"),
        b'-' | b'0'..=b'9' => scan_number(bytes, pos),
        _ => Err(format!("token JSON inesperado 0x{b:02x}")),
    }
}

fn scan_string(bytes: &[u8], pos: &mut usize) -> Result<String, String> {
    if bytes.get(*pos) != Some(&b'"') {
        return Err("esperada string JSON iniciada por '\"'".to_string());
    }
    let start = *pos;
    *pos += 1;
    while *pos < bytes.len() {
        let b = bytes[*pos];
        if b == b'\\' {
            *pos += 2;
            if *pos > bytes.len() {
                return Err("escape JSON truncado".to_string());
            }
        } else if b == b'"' {
            *pos += 1;
            let raw_slice = &bytes[start..*pos];
            let s = std::str::from_utf8(raw_slice)
                .map_err(|_| "string JSON não é UTF-8 válido".to_string())?;
            return serde_json::from_str::<String>(s)
                .map_err(|e| format!("string JSON inválida: {e}"));
        } else {
            *pos += 1;
        }
    }
    Err("string JSON não terminada".to_string())
}

fn expect_literal(bytes: &[u8], pos: &mut usize, lit: &[u8]) -> Result<(), String> {
    if bytes.get(*pos..*pos + lit.len()) == Some(lit) {
        *pos += lit.len();
        Ok(())
    } else {
        Err("literal JSON inválido".to_string())
    }
}

fn scan_number(bytes: &[u8], pos: &mut usize) -> Result<(), String> {
    let start = *pos;
    while *pos < bytes.len()
        && matches!(bytes[*pos], b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
    {
        *pos += 1;
    }
    let slice =
        std::str::from_utf8(&bytes[start..*pos]).map_err(|_| "número JSON inválido".to_string())?;
    serde_json::from_str::<Value>(slice)
        .map(|_| ())
        .map_err(|e| format!("número JSON inválido: {e}"))
}

// ---------------------------------------------------------------------------
// Helpers de validação estrutural e veredito JSON
// ---------------------------------------------------------------------------

fn check_exact_keys(
    section: &str,
    obj: &Map<String, Value>,
    expected: &[&str],
    errors: &mut Vec<String>,
) -> bool {
    let expected_set: BTreeSet<&str> = expected.iter().copied().collect();
    let actual_set: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    let missing: Vec<&str> = expected_set.difference(&actual_set).copied().collect();
    let extra: Vec<&str> = actual_set.difference(&expected_set).copied().collect();
    if !missing.is_empty() {
        errors.push(format!(
            "FAIL_CLOSED: campos obrigatórios ausentes em {section}: {}",
            missing.join(", ")
        ));
    }
    if !extra.is_empty() {
        errors.push(format!(
            "FAIL_CLOSED: campos desconhecidos proibidos em {section}: {}",
            extra.join(", ")
        ));
    }
    missing.is_empty() && extra.is_empty()
}

fn get_str<'a>(
    obj: &'a Map<String, Value>,
    key: &str,
    ctx: &str,
    errors: &mut Vec<String>,
) -> &'a str {
    match obj.get(key).and_then(Value::as_str) {
        Some(v) => v,
        None => {
            errors.push(format!("FAIL_CLOSED: {ctx}.{key} deve ser string"));
            ""
        }
    }
}

fn get_u64(
    obj: &Map<String, Value>,
    key: &str,
    ctx: &str,
    errors: &mut Vec<String>,
) -> Option<u64> {
    match obj.get(key).and_then(Value::as_u64) {
        Some(v) => Some(v),
        None => {
            errors.push(format!(
                "FAIL_CLOSED: {ctx}.{key} deve ser inteiro sem sinal"
            ));
            None
        }
    }
}

fn get_i64(
    obj: &Map<String, Value>,
    key: &str,
    ctx: &str,
    errors: &mut Vec<String>,
) -> Option<i64> {
    match obj.get(key).and_then(Value::as_i64) {
        Some(v) => Some(v),
        None => {
            errors.push(format!(
                "FAIL_CLOSED: {ctx}.{key} deve ser inteiro com sinal"
            ));
            None
        }
    }
}

fn push_rejection(
    rejection_codes: &mut Vec<String>,
    errors: &mut Vec<String>,
    code: &str,
    message: &str,
) {
    if !rejection_codes.iter().any(|c| c == code) {
        rejection_codes.push(code.to_string());
    }
    errors.push(format!("FAIL_CLOSED [{code}]: {message}"));
}

fn fail_verdict(
    errors: Vec<String>,
    checks_passed: Vec<String>,
    bundle_schema: Option<&str>,
    bundle_digest_hex: Option<&str>,
    rejection_codes: Vec<String>,
) -> Value {
    let mut obj = Map::new();
    obj.insert(
        "schema".to_string(),
        Value::String(PHOTONIC_H5_VERDICT_SCHEMA.to_string()),
    );
    obj.insert(
        "status".to_string(),
        Value::String("FAIL_CLOSED".to_string()),
    );
    if let Some(s) = bundle_schema {
        obj.insert("bundle_schema".to_string(), Value::String(s.to_string()));
    }
    if let Some(bd) = bundle_digest_hex {
        obj.insert(
            "bundle_digest_hex".to_string(),
            Value::String(bd.to_string()),
        );
    }
    obj.insert(
        "checks_passed".to_string(),
        Value::Array(checks_passed.into_iter().map(Value::String).collect()),
    );
    obj.insert(
        "errors".to_string(),
        Value::Array(errors.into_iter().map(Value::String).collect()),
    );
    obj.insert(
        "rejection_codes".to_string(),
        Value::Array(rejection_codes.into_iter().map(Value::String).collect()),
    );
    Value::Object(obj)
}

// ---------------------------------------------------------------------------
// Re-derivação independente dos digests AKG-CBOR-v1 + BLAKE3
// ---------------------------------------------------------------------------

fn compute_route_commitment_hex(
    act_digest_hex: &str,
    descriptor: &Map<String, Value>,
    wavelength_id: &str,
    switch_port: &str,
) -> Result<String, String> {
    let payload = serde_json::json!({
        "act_digest": act_digest_hex,
        "wavelength_id": wavelength_id,
        "switch_port": switch_port,
        "wavelength_nm": descriptor["wavelength_nm"],
        "route": descriptor["route"],
        "tenant": descriptor["tenant"],
        "data_class": descriptor["data_class"],
        "policy_epoch": descriptor["policy_epoch"],
    });
    blake3_domain_cbor_hex(DOMAIN_ROUTE_COMMITMENT, &payload)
}

fn compute_receipt_digest_hex(receipt: &Map<String, Value>) -> Result<String, String> {
    let payload = serde_json::json!({
        "act_id": receipt["act_id"],
        "handle_id": receipt["handle_id"],
        "policy_epoch": receipt["policy_epoch"],
        "safety_plane_epoch": receipt["safety_plane_epoch"],
        "route_commitment": receipt["route_commitment_hex"],
        "wavelength_id": receipt["wavelength_id"],
        "switch_port": receipt["switch_port"],
        "route": receipt["route"],
        "tenant": receipt["tenant"],
        "issued_at_ns": receipt["issued_at_ns"],
    });
    blake3_domain_cbor_hex(DOMAIN_FINALITY_RECEIPT, &payload)
}

fn compute_gnmi_sample_digest_hex(gnmi: &Map<String, Value>) -> Result<String, String> {
    let payload = serde_json::json!({
        "stream_id": gnmi["stream_id"],
        "cadence_ms": gnmi["cadence_ms"],
        "sampled_at_ns": gnmi["sampled_at_ns"],
        "pre_fec_ber_e12": gnmi["pre_fec_ber_e12"],
        "baseline_ber_e12": gnmi["baseline_ber_e12"],
        "observation_window_secs": gnmi["observation_window_secs"],
        "tfln_bias_drift_mv": gnmi["tfln_bias_drift_mv"],
        "measured_power_mw": gnmi["measured_power_mw"],
        "measured_temp_c": gnmi["measured_temp_c"],
        "hardware_fingerprint": gnmi["hardware_fingerprint_hex"],
    });
    blake3_domain_cbor_hex(DOMAIN_GNMI_SAMPLE, &payload)
}

fn compute_egress_digest_hex(
    route: &str,
    tenant: &str,
    wavelength_id: &str,
    switch_port: &str,
) -> Result<String, String> {
    let payload = serde_json::json!({
        "route": route,
        "tenant": tenant,
        "wavelength_id": wavelength_id,
        "switch_port": switch_port,
    });
    blake3_domain_cbor_hex(DOMAIN_IO_EGRESS, &payload)
}

fn compute_io_fingerprint_digest_hex(io_fp: &Map<String, Value>) -> Result<String, String> {
    let payload = serde_json::json!({
        "tap_id": io_fp["tap_id"],
        "route": io_fp["route"],
        "tenant": io_fp["tenant"],
        "wavelength_id": io_fp["wavelength_id"],
        "switch_port": io_fp["switch_port"],
        "egress_digest": io_fp["egress_digest_hex"],
        "receipt_digest": io_fp["receipt_digest_hex"],
        "captured_at_ns": io_fp["captured_at_ns"],
    });
    blake3_domain_cbor_hex(DOMAIN_IO_FINGERPRINT, &payload)
}

fn compute_ring6_chain_digest_hex(
    ring6: &Map<String, Value>,
    sample_digest_hex: &str,
    fingerprint_digest_hex: &str,
    receipt_digest_hex: &str,
) -> Result<String, String> {
    let payload = serde_json::json!({
        "escalation_path": ring6["escalation_path"],
        "reconciliation_route": ring6["reconciliation_route"],
        "verdict": ring6["verdict"],
        "prefec_ber_status": ring6["prefec_ber_status"],
        "bias_drift_status": ring6["bias_drift_status"],
        "policy_epoch": ring6["policy_epoch"],
        "safety_plane_epoch": ring6["safety_plane_epoch"],
        "sample_digest_hex": sample_digest_hex,
        "fingerprint_digest_hex": fingerprint_digest_hex,
        "receipt_digest_hex": receipt_digest_hex,
    });
    blake3_domain_cbor_hex(DOMAIN_RING6_CHAIN, &payload)
}

#[allow(clippy::too_many_arguments)]
fn compute_v1_envelope_hashes(
    kind: &str,
    act_digest_hex: &str,
    policy_epoch: u64,
    safety_plane_epoch: u64,
    wavelength_id: &str,
    switch_port: &str,
    sample_digest_hex: &str,
    fingerprint_digest_hex: &str,
    receipt_digest_hex: &str,
) -> Result<(String, String, String, Vec<String>), String> {
    let payload_digest = blake3_domain_cbor_hex(
        DOMAIN_V1_H5_EVIDENCE,
        &serde_json::json!({
            "kind": kind,
            "act_digest": act_digest_hex,
            "policy_epoch": policy_epoch,
            "safety_plane_epoch": safety_plane_epoch,
            "gnmi_sample_digest": sample_digest_hex,
            "io_fingerprint_digest": fingerprint_digest_hex,
            "receipt_digest": receipt_digest_hex,
            "ring6_escalation_tier": Value::Null,
            "reconciliation_route": V1_H5_RECONCILIATION_ROUTE,
        }),
    )?;
    let policy_digest = blake3_domain_cbor_hex(
        DOMAIN_V1_H5_EVIDENCE,
        &serde_json::json!({
            "current_policy_epoch": policy_epoch,
            "safety_plane_epoch": safety_plane_epoch,
            "wavelength_id": wavelength_id,
            "switch_port": switch_port,
        }),
    )?;
    let causal_parents = vec![
        sample_digest_hex.to_string(),
        receipt_digest_hex.to_string(),
        fingerprint_digest_hex.to_string(),
    ];
    let record_hash = blake3_domain_cbor_hex(
        DOMAIN_V1_H5_EVIDENCE,
        &serde_json::json!({
            "kind": kind,
            "subject": act_digest_hex,
            "payload_digest": payload_digest,
            "policy_digest": policy_digest,
            "causal_parents": causal_parents,
        }),
    )?;
    Ok((payload_digest, policy_digest, record_hash, causal_parents))
}

fn compute_h5_root_hex(
    v1_record_hash_hex: &str,
    mmr_leaf_index: u64,
    mmr_root_hex: &str,
    policy_epoch: u64,
    safety_plane_epoch: u64,
) -> Result<String, String> {
    let payload = serde_json::json!({
        "v1_record_hash": v1_record_hash_hex,
        "mmr_leaf_index": mmr_leaf_index,
        "mmr_root": mmr_root_hex,
        "policy_epoch": policy_epoch,
        "safety_plane_epoch": safety_plane_epoch,
        "reconciliation_route": V1_H5_RECONCILIATION_ROUTE,
    });
    blake3_domain_cbor_hex(DOMAIN_H5_ANCHOR, &payload)
}

fn bundle_unsigned_cbor_bytes(root: &Map<String, Value>) -> Result<Vec<u8>, String> {
    let unsigned = serde_json::json!({
        "schema": root["schema"],
        "profile": root["profile"],
        "descriptor": root["descriptor"],
        "finality_receipt": root["finality_receipt"],
        "gnmi_evidence": root["gnmi_evidence"],
        "io_fingerprint": root["io_fingerprint"],
        "ring6_chain": root["ring6_chain"],
        "v1_envelope": root["v1_envelope"],
        "mmr_leaf_index": root["mmr_leaf_index"],
        "mmr_root_hex": root["mmr_root_hex"],
        "h5_root_hex": root["h5_root_hex"],
        "act_digest_hex": root["act_digest_hex"],
        "receipt_digest_hex": root["receipt_digest_hex"],
        "public_key_hex": root["public_key_hex"],
    });
    akg_cbor_encode(&unsigned)
}

// ---------------------------------------------------------------------------
// Contrato de validação fechada: perfis IETF-204/205 e coerência temporal
// ---------------------------------------------------------------------------

/// Conjunto fechado de timestamps em nanossegundos extraídos de um `PhotonicH5BundleV1`
/// para validação de coerência temporal *fail-closed*.
#[derive(Debug, Clone, Copy)]
struct BundleTimestamps {
    freshness_ns: Option<u64>,
    sampled_at_ns: Option<u64>,
    observed_at_now_ns: Option<u64>,
    issued_at_ns: Option<u64>,
    captured_at_ns: Option<u64>,
}

/// Valida de forma fechada as pré-condições de perfil IETF (`IETF-204`, `IETF-205` e
/// `Optical-Lane-Activation`), em paridade estrita com `ContainmentGate`.
fn validate_ietf_profile_preconditions(
    profile: &str,
    act_type: &str,
    wavelength_nm: Option<u64>,
    lane_id: &str,
    rejection_codes: &mut Vec<String>,
    errors: &mut Vec<String>,
    checks_passed: &mut Vec<String>,
) {
    let Some(wl) = wavelength_nm.filter(|&v| v > 0 && v <= u32::MAX as u64) else {
        errors.push("FAIL_CLOSED: descriptor.wavelength_nm deve ser inteiro positivo".to_string());
        return;
    };

    match profile {
        "IETF-204" => {
            let in_band = (IETF_204_WAVELENGTH_MIN_NM..=IETF_204_WAVELENGTH_MAX_NM).contains(&wl);
            let valid_act = matches!(
                act_type,
                "ACTIVATE_OPTICAL_LINK" | "RECONFIGURE_OPTICAL_ROUTE"
            );
            if !in_band || !valid_act {
                push_rejection(
                    rejection_codes,
                    errors,
                    REJECTION_IETF_PROFILE_NOT_ALLOWED,
                    &format!(
                        "perfil IETF-204 exige wavelength_nm em {IETF_204_WAVELENGTH_MIN_NM}..={IETF_204_WAVELENGTH_MAX_NM} nm e ato de rota/link (recebido {wl} nm, {act_type})"
                    ),
                );
                return;
            }
        }
        "IETF-205" => {
            if !matches!(
                act_type,
                "ACTIVATE_OPTICAL_LINK" | "RECONFIGURE_OPTICAL_ROUTE"
            ) {
                push_rejection(
                    rejection_codes,
                    errors,
                    REJECTION_IETF_PROFILE_NOT_ALLOWED,
                    &format!(
                        "perfil IETF-205 exige ato ativo de egresso tensorial (recebido {act_type})"
                    ),
                );
                return;
            }
        }
        "Optical-Lane-Activation" => {
            if lane_id.trim().is_empty() || act_type != "ACTIVATE_OPTICAL_LINK" {
                push_rejection(
                    rejection_codes,
                    errors,
                    REJECTION_IETF_PROFILE_NOT_ALLOWED,
                    &format!(
                        "perfil Optical-Lane-Activation exige lane_id válido e ato ACTIVATE_OPTICAL_LINK (recebido {act_type})"
                    ),
                );
                return;
            }
        }
        other => {
            push_rejection(
                rejection_codes,
                errors,
                REJECTION_IETF_PROFILE_NOT_ALLOWED,
                &format!("perfil IETF '{other}' fora da allowlist canônica"),
            );
            return;
        }
    }

    checks_passed.push("ietf_profile_preconditions".to_string());
}

/// Valida de forma fechada a coerência temporal entre `descriptor.freshness_ns`,
/// `gnmi_evidence.sampled_at_ns`, `gnmi_evidence.observed_at_now_ns`,
/// `finality_receipt.issued_at_ns` e `io_fingerprint.captured_at_ns`.
fn validate_temporal_coherence(
    timestamps: BundleTimestamps,
    max_freshness_window_ns: u64,
    rejection_codes: &mut Vec<String>,
    errors: &mut Vec<String>,
    checks_passed: &mut Vec<String>,
) {
    let initial_errors = errors.len();

    let freshness_ns = match timestamps.freshness_ns {
        Some(v) if v > 0 => Some(v),
        _ => {
            push_rejection(
                rejection_codes,
                errors,
                REJECTION_TIMESTAMP_INCOHERENT,
                "descriptor.freshness_ns deve ser inteiro positivo",
            );
            None
        }
    };
    let issued_at_ns = match timestamps.issued_at_ns {
        Some(v) if v > 0 => Some(v),
        _ => {
            push_rejection(
                rejection_codes,
                errors,
                REJECTION_TIMESTAMP_INCOHERENT,
                "finality_receipt.issued_at_ns deve ser inteiro positivo",
            );
            None
        }
    };
    let captured_at_ns = match timestamps.captured_at_ns {
        Some(v) if v > 0 => Some(v),
        _ => {
            push_rejection(
                rejection_codes,
                errors,
                REJECTION_TIMESTAMP_INCOHERENT,
                "io_fingerprint.captured_at_ns deve ser inteiro positivo",
            );
            None
        }
    };

    let (sampled_at_ns, observed_at_now_ns) = match (
        timestamps.sampled_at_ns,
        timestamps.observed_at_now_ns,
    ) {
        (Some(s), Some(now)) if s > 0 && now > 0 => {
            if s > now || (now - s) > GNMI_MAX_AGE_NS {
                push_rejection(
                    rejection_codes,
                    errors,
                    REJECTION_TIMESTAMP_INCOHERENT,
                    "telemetria gNMI futura ou stale (>100 ms) em relação a gnmi_evidence.observed_at_now_ns",
                );
            }
            (Some(s), Some(now))
        }
        _ => {
            push_rejection(
                rejection_codes,
                errors,
                REJECTION_TIMESTAMP_INCOHERENT,
                "telemetria gNMI ausente ou com timestamp não positivo",
            );
            (None, None)
        }
    };

    if let (Some(freshness), Some(now)) = (freshness_ns, observed_at_now_ns) {
        if freshness > now {
            push_rejection(
                rejection_codes,
                errors,
                REJECTION_FRESHNESS_EXPIRED,
                "descriptor.freshness_ns excede gnmi_evidence.observed_at_now_ns (descritor expirado/futuro)",
            );
        } else if (now - freshness) > max_freshness_window_ns {
            push_rejection(
                rejection_codes,
                errors,
                REJECTION_FRESHNESS_EXPIRED,
                &format!(
                    "descriptor.freshness_ns fora da janela de frescor permitida (0 <= observed_at_now_ns - freshness_ns <= {max_freshness_window_ns})"
                ),
            );
        } else {
            checks_passed.push("descriptor_freshness_valid".to_string());
        }
    }

    if let Some(issued) = issued_at_ns {
        if let Some(freshness) = freshness_ns {
            if issued < freshness {
                push_rejection(
                    rejection_codes,
                    errors,
                    REJECTION_TIMESTAMP_INCOHERENT,
                    "finality_receipt.issued_at_ns precede descriptor.freshness_ns",
                );
            }
        }
        if let Some(sampled) = sampled_at_ns {
            if issued < sampled {
                push_rejection(
                    rejection_codes,
                    errors,
                    REJECTION_TIMESTAMP_INCOHERENT,
                    "finality_receipt.issued_at_ns precede gnmi_evidence.sampled_at_ns",
                );
            }
        }
        if let Some(now) = observed_at_now_ns {
            if issued > now || issued.abs_diff(now) > max_freshness_window_ns {
                push_rejection(
                    rejection_codes,
                    errors,
                    REJECTION_TIMESTAMP_INCOHERENT,
                    "finality_receipt.issued_at_ns excede gnmi_evidence.observed_at_now_ns ou janela de frescor",
                );
            }
        }
    }

    if let Some(captured) = captured_at_ns {
        if let Some(freshness) = freshness_ns {
            if captured < freshness {
                push_rejection(
                    rejection_codes,
                    errors,
                    REJECTION_TIMESTAMP_INCOHERENT,
                    "io_fingerprint.captured_at_ns precede descriptor.freshness_ns",
                );
            }
        }
        if let Some(sampled) = sampled_at_ns {
            if captured < sampled {
                push_rejection(
                    rejection_codes,
                    errors,
                    REJECTION_TIMESTAMP_INCOHERENT,
                    "io_fingerprint.captured_at_ns precede gnmi_evidence.sampled_at_ns",
                );
            }
        }
        if let Some(now) = observed_at_now_ns {
            if captured > now
                || (now - captured) > GNMI_MAX_AGE_NS
                || captured.abs_diff(now) > max_freshness_window_ns
            {
                push_rejection(
                    rejection_codes,
                    errors,
                    REJECTION_TIMESTAMP_INCOHERENT,
                    "io_fingerprint.captured_at_ns fora da janela coerente de 100 ms até gnmi_evidence.observed_at_now_ns",
                );
            }
        }
    }

    if errors.len() == initial_errors {
        checks_passed.push("temporal_coherence_valid".to_string());
    }
}

// ---------------------------------------------------------------------------
// Verificação fail-closed completa de PhotonicH5BundleV1
// ---------------------------------------------------------------------------

/// Verifica de forma independente e *fail-closed* um bundle JSON bruto `PhotonicH5BundleV1`
/// contra a chave pública Ed25519 confiável fornecida externamente (`--trusted-pubkey-hex`).
pub fn verify_bundle_json_text(raw_json: &str, trusted_pubkey_hex: &str) -> Value {
    verify_bundle_json_text_with_freshness_window(
        raw_json,
        trusted_pubkey_hex,
        MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS,
    )
}

/// Verifica de forma independente e *fail-closed* um bundle JSON bruto `PhotonicH5BundleV1`
/// com janela máxima de idade do descritor limitada a `1..=MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS`.
pub fn verify_bundle_json_text_with_freshness_window(
    raw_json: &str,
    trusted_pubkey_hex: &str,
    max_freshness_window_ns: u64,
) -> Value {
    let mut checks_passed = Vec::new();
    let mut errors = Vec::new();
    let mut rejection_codes = Vec::new();

    if max_freshness_window_ns == 0 || max_freshness_window_ns > MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS
    {
        push_rejection(
            &mut rejection_codes,
            &mut errors,
            REJECTION_FRESHNESS_EXPIRED,
            &format!(
                "max_freshness_window_ns inválido ou acima do teto canônico (esperado 1..={MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS})"
            ),
        );
        return fail_verdict(errors, checks_passed, None, None, rejection_codes);
    }

    // 0. Valida e carrega a âncora externa confiável ANTES de confiar em qualquer campo do JSON.
    let normalized_trusted = trusted_pubkey_hex.trim().to_ascii_lowercase();
    if normalized_trusted.is_empty() || !is_nonzero_lower_hex(&normalized_trusted, 64) {
        push_rejection(
            &mut rejection_codes,
            &mut errors,
            REJECTION_TRUSTED_PUBKEY_MISSING,
            "âncora externa confiável (--trusted-pubkey-hex) ausente, inválida ou nula (esperados 32 bytes hex)",
        );
        return fail_verdict(errors, checks_passed, None, None, rejection_codes);
    }
    let pubkey_bytes = match decode_lower_hex_exact::<32>(&normalized_trusted) {
        Ok(b) => b,
        Err(err) => {
            push_rejection(
                &mut rejection_codes,
                &mut errors,
                REJECTION_TRUSTED_PUBKEY_MISSING,
                &format!("chave pública Ed25519 confiável inválida: {err}"),
            );
            return fail_verdict(errors, checks_passed, None, None, rejection_codes);
        }
    };
    let verifying_key = match VerifyingKey::from_bytes(&pubkey_bytes) {
        Ok(vk) => vk,
        Err(err) => {
            push_rejection(
                &mut rejection_codes,
                &mut errors,
                REJECTION_TRUSTED_PUBKEY_MISSING,
                &format!("chave pública Ed25519 confiável rejeitada: {err}"),
            );
            return fail_verdict(errors, checks_passed, None, None, rejection_codes);
        }
    };

    // 1. Rejeita chaves JSON duplicadas e faz parse estrito.
    if let Err(err) = check_no_duplicate_json_keys(raw_json) {
        return fail_verdict(
            vec![format!(
                "FAIL_CLOSED: JSON inválido ou com chaves duplicadas na entrada do bundle: {err}"
            )],
            checks_passed,
            None,
            None,
            rejection_codes,
        );
    }
    let root_value: Value = match serde_json::from_str(raw_json) {
        Ok(v) => v,
        Err(err) => {
            return fail_verdict(
                vec![format!(
                    "FAIL_CLOSED: falha ao analisar JSON do bundle: {err}"
                )],
                checks_passed,
                None,
                None,
                rejection_codes,
            );
        }
    };

    let Some(root_obj) = root_value.as_object() else {
        return fail_verdict(
            vec!["FAIL_CLOSED: raiz do pacote H5 deve ser um objeto JSON".to_string()],
            checks_passed,
            None,
            None,
            rejection_codes,
        );
    };

    let bundle_schema = root_obj.get("schema").and_then(Value::as_str);
    let bundle_digest_hint = root_obj.get("bundle_digest_hex").and_then(Value::as_str);

    if !check_exact_keys("bundle", root_obj, BUNDLE_REQUIRED_KEYS, &mut errors) {
        return fail_verdict(
            errors,
            checks_passed,
            bundle_schema,
            bundle_digest_hint,
            rejection_codes,
        );
    }

    if bundle_schema != Some(PHOTONIC_H5_BUNDLE_SCHEMA) {
        errors.push(format!(
            "FAIL_CLOSED: schema inválido '{}' (esperado '{}')",
            bundle_schema.unwrap_or("<ausente>"),
            PHOTONIC_H5_BUNDLE_SCHEMA
        ));
    } else {
        checks_passed.push("schema_photonic_h5_v1".to_string());
    }

    let profile = get_str(root_obj, "profile", "bundle", &mut errors);
    if !ALLOWED_IETF_PROFILES.contains(&profile) {
        errors.push(format!("FAIL_CLOSED: perfil IETF inválido '{profile}'"));
    } else {
        checks_passed.push("ietf_profile".to_string());
    }

    let Some(descriptor) = root_obj.get("descriptor").and_then(Value::as_object) else {
        errors.push("FAIL_CLOSED: descriptor deve ser um objeto JSON".to_string());
        return fail_verdict(
            errors,
            checks_passed,
            bundle_schema,
            bundle_digest_hint,
            rejection_codes,
        );
    };
    let Some(receipt) = root_obj.get("finality_receipt").and_then(Value::as_object) else {
        errors.push("FAIL_CLOSED: finality_receipt deve ser um objeto JSON".to_string());
        return fail_verdict(
            errors,
            checks_passed,
            bundle_schema,
            bundle_digest_hint,
            rejection_codes,
        );
    };
    let Some(gnmi) = root_obj.get("gnmi_evidence").and_then(Value::as_object) else {
        errors.push("FAIL_CLOSED: gnmi_evidence deve ser um objeto JSON".to_string());
        return fail_verdict(
            errors,
            checks_passed,
            bundle_schema,
            bundle_digest_hint,
            rejection_codes,
        );
    };
    let Some(io_fp) = root_obj.get("io_fingerprint").and_then(Value::as_object) else {
        errors.push("FAIL_CLOSED: io_fingerprint deve ser um objeto JSON".to_string());
        return fail_verdict(
            errors,
            checks_passed,
            bundle_schema,
            bundle_digest_hint,
            rejection_codes,
        );
    };
    let Some(ring6) = root_obj.get("ring6_chain").and_then(Value::as_object) else {
        errors.push("FAIL_CLOSED: ring6_chain deve ser um objeto JSON".to_string());
        return fail_verdict(
            errors,
            checks_passed,
            bundle_schema,
            bundle_digest_hint,
            rejection_codes,
        );
    };
    let Some(v1) = root_obj.get("v1_envelope").and_then(Value::as_object) else {
        errors.push("FAIL_CLOSED: v1_envelope deve ser um objeto JSON".to_string());
        return fail_verdict(
            errors,
            checks_passed,
            bundle_schema,
            bundle_digest_hint,
            rejection_codes,
        );
    };

    let ok_sub = check_exact_keys(
        "descriptor",
        descriptor,
        DESCRIPTOR_REQUIRED_KEYS,
        &mut errors,
    ) & check_exact_keys(
        "finality_receipt",
        receipt,
        RECEIPT_REQUIRED_KEYS,
        &mut errors,
    ) & check_exact_keys("gnmi_evidence", gnmi, GNMI_REQUIRED_KEYS, &mut errors)
        & check_exact_keys("io_fingerprint", io_fp, IO_FP_REQUIRED_KEYS, &mut errors)
        & check_exact_keys("ring6_chain", ring6, RING6_REQUIRED_KEYS, &mut errors)
        & check_exact_keys("v1_envelope", v1, V1_ENVELOPE_REQUIRED_KEYS, &mut errors);
    if !ok_sub || !errors.is_empty() {
        return fail_verdict(
            errors,
            checks_passed,
            bundle_schema,
            bundle_digest_hint,
            rejection_codes,
        );
    }

    // 2. Validar os 16 campos obrigatórios do OpticalCandidateAct e re-derivar act_digest.
    for field in [
        "act_id",
        "package_id",
        "chiplet_id",
        "lane_id",
        "route",
        "tenant",
        "data_class",
        "nonce",
    ] {
        let val = get_str(descriptor, field, "descriptor", &mut errors);
        if !is_nonempty_clean_str(val) {
            errors.push(format!(
                "FAIL_CLOSED: descriptor.{field} inválido ou não normalizado NFC"
            ));
        }
    }
    let act_type = get_str(descriptor, "act_type", "descriptor", &mut errors);
    if !ALLOWED_ACT_TYPES.contains(&act_type) {
        errors.push(format!(
            "FAIL_CLOSED: descriptor.act_type inválido '{act_type}'"
        ));
    }
    let desc_profile = get_str(descriptor, "ietf_profile", "descriptor", &mut errors);
    if !ALLOWED_IETF_PROFILES.contains(&desc_profile) {
        errors.push(format!(
            "FAIL_CLOSED: descriptor.ietf_profile inválido '{desc_profile}'"
        ));
    } else if desc_profile != profile {
        errors.push(format!(
            "FAIL_CLOSED: bundle.profile '{profile}' diverge de descriptor.ietf_profile '{desc_profile}'"
        ));
    }
    let revocation_state = get_str(descriptor, "revocation_state", "descriptor", &mut errors);
    if revocation_state != "ACTIVE" {
        errors.push(format!(
            "FAIL_CLOSED: descriptor.revocation_state deve ser 'ACTIVE' (recebido '{revocation_state}')"
        ));
    }

    let desc_lane_id = get_str(descriptor, "lane_id", "descriptor", &mut errors);
    let desc_wavelength = get_u64(descriptor, "wavelength_nm", "descriptor", &mut errors);
    let desc_policy_epoch = get_u64(descriptor, "policy_epoch", "descriptor", &mut errors);
    let desc_freshness_ns = get_u64(descriptor, "freshness_ns", "descriptor", &mut errors);
    let desc_power_bound = get_u64(descriptor, "power_bound_mw", "descriptor", &mut errors);
    let desc_thermal_bound = get_i64(descriptor, "thermal_bound_c", "descriptor", &mut errors);

    validate_ietf_profile_preconditions(
        desc_profile,
        act_type,
        desc_wavelength,
        desc_lane_id,
        &mut rejection_codes,
        &mut errors,
        &mut checks_passed,
    );
    if desc_policy_epoch.is_none_or(|v| v == 0) {
        errors.push("FAIL_CLOSED: descriptor.policy_epoch deve ser inteiro positivo".to_string());
    }
    if desc_power_bound.is_none_or(|v| v == 0 || v > u32::MAX as u64) {
        errors.push("FAIL_CLOSED: descriptor.power_bound_mw deve ser inteiro positivo".to_string());
    }
    if desc_thermal_bound.is_none_or(|v| v <= 0 || v > i32::MAX as i64) {
        errors
            .push("FAIL_CLOSED: descriptor.thermal_bound_c deve ser inteiro positivo".to_string());
    }

    if !errors.is_empty() {
        return fail_verdict(
            errors,
            checks_passed,
            bundle_schema,
            bundle_digest_hint,
            rejection_codes,
        );
    }

    let expected_act_digest =
        match blake3_domain_cbor_hex(DOMAIN_CANDIDATE_ACT, &Value::Object(descriptor.clone())) {
            Ok(d) => d,
            Err(err) => {
                errors.push(format!(
                    "FAIL_CLOSED: falha AKG-CBOR-v1 em descriptor: {err}"
                ));
                return fail_verdict(
                    errors,
                    checks_passed,
                    bundle_schema,
                    bundle_digest_hint,
                    rejection_codes,
                );
            }
        };
    let claimed_act_digest = get_str(root_obj, "act_digest_hex", "bundle", &mut errors);
    if !is_nonzero_lower_hex(claimed_act_digest, 64)
        || !constant_time_str_eq(claimed_act_digest, &expected_act_digest)
    {
        errors.push(
            "FAIL_CLOSED: act_digest_hex diverge da re-derivação canônica BLAKE3".to_string(),
        );
    } else {
        checks_passed.push("act_digest_rederived".to_string());
    }

    // 3. Validar FinalityReceipt, route_commitment e re-derivar receipt_digest.
    for field in [
        "act_id",
        "handle_id",
        "wavelength_id",
        "switch_port",
        "route",
        "tenant",
    ] {
        let val = get_str(receipt, field, "finality_receipt", &mut errors);
        if !is_nonempty_clean_str(val) {
            errors.push(format!("FAIL_CLOSED: finality_receipt.{field} inválido"));
        }
    }
    let rcpt_policy_epoch = get_u64(receipt, "policy_epoch", "finality_receipt", &mut errors);
    let rcpt_safety_epoch = get_u64(
        receipt,
        "safety_plane_epoch",
        "finality_receipt",
        &mut errors,
    );
    let rcpt_issued_at = get_u64(receipt, "issued_at_ns", "finality_receipt", &mut errors);
    if rcpt_policy_epoch.is_none_or(|v| v == 0) {
        errors.push(
            "FAIL_CLOSED: finality_receipt.policy_epoch deve ser inteiro positivo".to_string(),
        );
    }
    if rcpt_safety_epoch.is_none_or(|v| v == 0) {
        errors.push(
            "FAIL_CLOSED: finality_receipt.safety_plane_epoch deve ser inteiro positivo"
                .to_string(),
        );
    }

    let desc_act_id = get_str(descriptor, "act_id", "descriptor", &mut errors);
    let desc_route = get_str(descriptor, "route", "descriptor", &mut errors);
    let desc_tenant = get_str(descriptor, "tenant", "descriptor", &mut errors);
    let rcpt_act_id = get_str(receipt, "act_id", "finality_receipt", &mut errors);
    let rcpt_route = get_str(receipt, "route", "finality_receipt", &mut errors);
    let rcpt_tenant = get_str(receipt, "tenant", "finality_receipt", &mut errors);
    let rcpt_wavelength_id = get_str(receipt, "wavelength_id", "finality_receipt", &mut errors);
    let rcpt_switch_port = get_str(receipt, "switch_port", "finality_receipt", &mut errors);
    let rcpt_commitment = get_str(
        receipt,
        "route_commitment_hex",
        "finality_receipt",
        &mut errors,
    );

    if rcpt_act_id != desc_act_id
        || rcpt_policy_epoch != desc_policy_epoch
        || rcpt_route != desc_route
        || rcpt_tenant != desc_tenant
    {
        errors.push("FAIL_CLOSED: finality_receipt diverge dos vínculos do descriptor".to_string());
    }

    let expected_route_commitment = match compute_route_commitment_hex(
        &expected_act_digest,
        descriptor,
        rcpt_wavelength_id,
        rcpt_switch_port,
    ) {
        Ok(d) => d,
        Err(err) => {
            errors.push(format!(
                "FAIL_CLOSED: falha ao derivar route_commitment: {err}"
            ));
            String::new()
        }
    };
    if !is_nonzero_lower_hex(rcpt_commitment, 64)
        || !constant_time_str_eq(rcpt_commitment, &expected_route_commitment)
    {
        errors.push(
            "FAIL_CLOSED: route_commitment_hex diverge da re-derivação canônica BLAKE3".to_string(),
        );
    } else {
        checks_passed.push("route_commitment_rederived".to_string());
    }

    let expected_receipt_digest = match compute_receipt_digest_hex(receipt) {
        Ok(d) => d,
        Err(err) => {
            errors.push(format!(
                "FAIL_CLOSED: falha ao derivar receipt_digest: {err}"
            ));
            String::new()
        }
    };
    let claimed_receipt_digest = get_str(root_obj, "receipt_digest_hex", "bundle", &mut errors);
    if !is_nonzero_lower_hex(claimed_receipt_digest, 64)
        || !constant_time_str_eq(claimed_receipt_digest, &expected_receipt_digest)
    {
        errors.push(
            "FAIL_CLOSED: receipt_digest_hex diverge da re-derivação canônica BLAKE3".to_string(),
        );
    } else {
        checks_passed.push("finality_receipt_rederived".to_string());
    }

    // 4. Validar telemetria gNMI (cadência <= 100 ms, frescor <= 100 ms, PHOT-I12, bias drift TFLN).
    let stream_id = get_str(gnmi, "stream_id", "gnmi_evidence", &mut errors);
    if !is_nonempty_clean_str(stream_id) {
        errors.push("FAIL_CLOSED: gnmi_evidence.stream_id ausente".to_string());
    }
    let cadence_ms = get_u64(gnmi, "cadence_ms", "gnmi_evidence", &mut errors);
    if cadence_ms.is_none_or(|c| c == 0 || c > GNMI_MAX_CADENCE_MS) {
        errors.push("FAIL_CLOSED: gnmi_evidence.cadence_ms fora do limite 1..=100 ms".to_string());
    }
    let sampled_at_ns = get_u64(gnmi, "sampled_at_ns", "gnmi_evidence", &mut errors);
    let observed_at_now_ns = get_u64(gnmi, "observed_at_now_ns", "gnmi_evidence", &mut errors);

    let pre_fec_ber = get_u64(gnmi, "pre_fec_ber_e12", "gnmi_evidence", &mut errors);
    let baseline_ber = get_u64(gnmi, "baseline_ber_e12", "gnmi_evidence", &mut errors);
    let obs_window = get_u64(
        gnmi,
        "observation_window_secs",
        "gnmi_evidence",
        &mut errors,
    );
    match (pre_fec_ber, baseline_ber, obs_window) {
        (Some(ber), Some(base), Some(win)) if base > 0 && win > 0 => {
            let delta = u128::from(ber.saturating_sub(base));
            let lhs = delta.saturating_mul(PHOT_I12_SECONDS_PER_DAY);
            let rhs = 9u128
                .saturating_mul(u128::from(base))
                .saturating_mul(u128::from(win));
            if lhs >= rhs {
                errors.push(
                    "FAIL_CLOSED: tripwire PHOT-I12 violado (pre-FEC BER trending >= 1 década/dia)"
                        .to_string(),
                );
            }
        }
        _ => {
            errors
                .push("FAIL_CLOSED: parâmetros pre-FEC BER inválidos em gnmi_evidence".to_string());
        }
    }

    let bias_drift = get_i64(gnmi, "tfln_bias_drift_mv", "gnmi_evidence", &mut errors);
    let max_bias_drift = get_u64(gnmi, "max_tfln_bias_drift_mv", "gnmi_evidence", &mut errors);
    match (bias_drift, max_bias_drift) {
        (Some(d), Some(max_d)) if d.unsigned_abs() <= max_d => {}
        _ => {
            errors.push("FAIL_CLOSED: bias drift TFLN fora do envelope permitido".to_string());
        }
    }

    let measured_power = get_u64(gnmi, "measured_power_mw", "gnmi_evidence", &mut errors);
    let measured_temp = get_i64(gnmi, "measured_temp_c", "gnmi_evidence", &mut errors);
    match (
        measured_power,
        desc_power_bound,
        measured_temp,
        desc_thermal_bound,
    ) {
        (Some(p), Some(p_max), Some(t), Some(t_max)) if p <= p_max && t <= t_max => {}
        _ => {
            errors.push(
                "FAIL_CLOSED: potência ou temperatura gNMI excede limites do descriptor"
                    .to_string(),
            );
        }
    }

    let hw_fp = get_str(
        gnmi,
        "hardware_fingerprint_hex",
        "gnmi_evidence",
        &mut errors,
    );
    if !is_nonzero_lower_hex(hw_fp, 64) {
        errors.push(
            "FAIL_CLOSED: gnmi_evidence.hardware_fingerprint_hex inválido ou nulo".to_string(),
        );
    }

    let expected_sample_digest = match compute_gnmi_sample_digest_hex(gnmi) {
        Ok(d) => d,
        Err(err) => {
            errors.push(format!(
                "FAIL_CLOSED: falha ao derivar sample_digest: {err}"
            ));
            String::new()
        }
    };
    let claimed_sample_digest = get_str(gnmi, "sample_digest_hex", "gnmi_evidence", &mut errors);
    if !is_nonzero_lower_hex(claimed_sample_digest, 64)
        || !constant_time_str_eq(claimed_sample_digest, &expected_sample_digest)
    {
        errors.push(
            "FAIL_CLOSED: gnmi_evidence.sample_digest_hex diverge da re-derivação BLAKE3"
                .to_string(),
        );
    } else {
        checks_passed.push("gnmi_100ms_and_phot_i12".to_string());
    }

    // 5. Validar reconciliação do fingerprint de I/O (network tap) contra egresso autorizado e recibo.
    let tap_id = get_str(io_fp, "tap_id", "io_fingerprint", &mut errors);
    if !is_nonempty_clean_str(tap_id) {
        errors.push("FAIL_CLOSED: io_fingerprint.tap_id ausente".to_string());
    }
    let captured_at_ns = get_u64(io_fp, "captured_at_ns", "io_fingerprint", &mut errors);
    validate_temporal_coherence(
        BundleTimestamps {
            freshness_ns: desc_freshness_ns,
            sampled_at_ns,
            observed_at_now_ns,
            issued_at_ns: rcpt_issued_at,
            captured_at_ns,
        },
        max_freshness_window_ns,
        &mut rejection_codes,
        &mut errors,
        &mut checks_passed,
    );
    let io_route = get_str(io_fp, "route", "io_fingerprint", &mut errors);
    let io_tenant = get_str(io_fp, "tenant", "io_fingerprint", &mut errors);
    let io_wavelength = get_str(io_fp, "wavelength_id", "io_fingerprint", &mut errors);
    let io_port = get_str(io_fp, "switch_port", "io_fingerprint", &mut errors);
    if io_route != desc_route
        || io_tenant != desc_tenant
        || io_wavelength != rcpt_wavelength_id
        || io_port != rcpt_switch_port
    {
        errors.push("FAIL_CLOSED: io_fingerprint diverge do egresso autorizado".to_string());
    }

    let expected_egress_digest = match compute_egress_digest_hex(
        desc_route,
        desc_tenant,
        rcpt_wavelength_id,
        rcpt_switch_port,
    ) {
        Ok(d) => d,
        Err(err) => {
            errors.push(format!(
                "FAIL_CLOSED: falha ao derivar egress_digest: {err}"
            ));
            String::new()
        }
    };
    let claimed_egress = get_str(io_fp, "egress_digest_hex", "io_fingerprint", &mut errors);
    if !is_nonzero_lower_hex(claimed_egress, 64)
        || !constant_time_str_eq(claimed_egress, &expected_egress_digest)
    {
        errors.push(
            "FAIL_CLOSED: io_fingerprint.egress_digest_hex diverge do egresso autorizado"
                .to_string(),
        );
    }
    let io_rcpt_digest = get_str(io_fp, "receipt_digest_hex", "io_fingerprint", &mut errors);
    if !is_nonzero_lower_hex(io_rcpt_digest, 64)
        || !constant_time_str_eq(io_rcpt_digest, &expected_receipt_digest)
    {
        errors.push(
            "FAIL_CLOSED: io_fingerprint.receipt_digest_hex diverge de receipt_digest_hex"
                .to_string(),
        );
    }

    let expected_fp_digest = match compute_io_fingerprint_digest_hex(io_fp) {
        Ok(d) => d,
        Err(err) => {
            errors.push(format!(
                "FAIL_CLOSED: falha ao derivar fingerprint_digest: {err}"
            ));
            String::new()
        }
    };
    let claimed_fp_digest = get_str(
        io_fp,
        "fingerprint_digest_hex",
        "io_fingerprint",
        &mut errors,
    );
    if !is_nonzero_lower_hex(claimed_fp_digest, 64)
        || !constant_time_str_eq(claimed_fp_digest, &expected_fp_digest)
    {
        errors.push(
            "FAIL_CLOSED: io_fingerprint.fingerprint_digest_hex diverge da re-derivação"
                .to_string(),
        );
    } else {
        checks_passed.push("io_fingerprint_reconciled".to_string());
    }

    // 6. Validar cadeia Ring 6 + V1 (EvidenceEnvelope) + âncora H5.
    let r6_esc = get_str(ring6, "escalation_path", "ring6_chain", &mut errors);
    let r6_route = get_str(ring6, "reconciliation_route", "ring6_chain", &mut errors);
    let r6_verdict = get_str(ring6, "verdict", "ring6_chain", &mut errors);
    let r6_ber = get_str(ring6, "prefec_ber_status", "ring6_chain", &mut errors);
    let r6_bias = get_str(ring6, "bias_drift_status", "ring6_chain", &mut errors);
    let r6_policy_epoch = get_u64(ring6, "policy_epoch", "ring6_chain", &mut errors);
    let r6_safety_epoch = get_u64(ring6, "safety_plane_epoch", "ring6_chain", &mut errors);

    if r6_esc != RING6_PHOTONIC_ESCALATION_PATH
        || r6_route != V1_H5_RECONCILIATION_ROUTE
        || r6_verdict != "admitted"
        || r6_ber != "NOMINAL"
        || r6_bias != "NOMINAL"
        || r6_policy_epoch != rcpt_policy_epoch
        || r6_safety_epoch != rcpt_safety_epoch
    {
        errors.push("FAIL_CLOSED: ring6_chain inválido ou não admitido".to_string());
    }

    let expected_ring6_digest = match compute_ring6_chain_digest_hex(
        ring6,
        &expected_sample_digest,
        &expected_fp_digest,
        &expected_receipt_digest,
    ) {
        Ok(d) => d,
        Err(err) => {
            errors.push(format!("FAIL_CLOSED: falha ao derivar ring6_chain: {err}"));
            String::new()
        }
    };
    let claimed_ring6_digest = get_str(ring6, "chain_digest_hex", "ring6_chain", &mut errors);
    if !is_nonzero_lower_hex(claimed_ring6_digest, 64)
        || !constant_time_str_eq(claimed_ring6_digest, &expected_ring6_digest)
    {
        errors
            .push("FAIL_CLOSED: ring6_chain.chain_digest_hex diverge da re-derivação".to_string());
    } else {
        checks_passed.push("ring6_chain".to_string());
    }

    let v1_kind = get_str(v1, "kind", "v1_envelope", &mut errors);
    if !is_nonempty_clean_str(v1_kind) || v1_kind != V1_FINALITY_KIND {
        errors.push(format!(
            "FAIL_CLOSED: v1_envelope.kind inválido '{v1_kind}'"
        ));
    }

    let mut expected_record_hash = String::new();
    if let (Some(pe), Some(se)) = (rcpt_policy_epoch, rcpt_safety_epoch) {
        match compute_v1_envelope_hashes(
            v1_kind,
            &expected_act_digest,
            pe,
            se,
            rcpt_wavelength_id,
            rcpt_switch_port,
            &expected_sample_digest,
            &expected_fp_digest,
            &expected_receipt_digest,
        ) {
            Ok((exp_payload, exp_policy, exp_record, exp_parents)) => {
                expected_record_hash = exp_record;
                let v1_subject = get_str(v1, "subject_hex", "v1_envelope", &mut errors);
                let v1_payload = get_str(v1, "payload_digest_hex", "v1_envelope", &mut errors);
                let v1_policy = get_str(v1, "policy_digest_hex", "v1_envelope", &mut errors);
                let v1_record = get_str(v1, "record_hash_hex", "v1_envelope", &mut errors);
                let v1_parents: Option<Vec<&str>> = v1
                    .get("causal_parents_hex")
                    .and_then(Value::as_array)
                    .map(|arr| arr.iter().filter_map(Value::as_str).collect());
                let parents_match = v1_parents.as_ref().is_some_and(|p| {
                    p.len() == exp_parents.len()
                        && p.iter()
                            .zip(exp_parents.iter())
                            .all(|(a, b)| constant_time_str_eq(a, b))
                });
                if !is_nonzero_lower_hex(v1_subject, 64)
                    || !constant_time_str_eq(v1_subject, &expected_act_digest)
                    || !is_nonzero_lower_hex(v1_payload, 64)
                    || !constant_time_str_eq(v1_payload, &exp_payload)
                    || !is_nonzero_lower_hex(v1_policy, 64)
                    || !constant_time_str_eq(v1_policy, &exp_policy)
                    || !is_nonzero_lower_hex(v1_record, 64)
                    || !constant_time_str_eq(v1_record, &expected_record_hash)
                    || !parents_match
                {
                    errors.push(
                        "FAIL_CLOSED: v1_envelope diverge da cadeia causal V1/H5 esperada"
                            .to_string(),
                    );
                } else {
                    checks_passed.push("v1_envelope_chain".to_string());
                }
            }
            Err(err) => {
                errors.push(format!("FAIL_CLOSED: falha ao derivar v1_envelope: {err}"));
            }
        }
    }

    let mmr_leaf_index = get_u64(root_obj, "mmr_leaf_index", "bundle", &mut errors);
    let mmr_root_hex = get_str(root_obj, "mmr_root_hex", "bundle", &mut errors);
    let claimed_h5_root = get_str(root_obj, "h5_root_hex", "bundle", &mut errors);
    if !is_nonzero_lower_hex(mmr_root_hex, 64) {
        errors.push("FAIL_CLOSED: mmr_root_hex inválido ou nulo".to_string());
    } else if let (Some(leaf_idx), Some(pe), Some(se)) =
        (mmr_leaf_index, rcpt_policy_epoch, rcpt_safety_epoch)
    {
        match compute_h5_root_hex(&expected_record_hash, leaf_idx, mmr_root_hex, pe, se) {
            Ok(expected_h5_root) => {
                if !is_nonzero_lower_hex(claimed_h5_root, 64)
                    || !constant_time_str_eq(claimed_h5_root, &expected_h5_root)
                {
                    errors
                        .push("FAIL_CLOSED: h5_root_hex diverge da âncora canônica H5".to_string());
                } else {
                    checks_passed.push("h5_anchor_root".to_string());
                }
            }
            Err(err) => {
                errors.push(format!("FAIL_CLOSED: falha ao derivar h5_root: {err}"));
            }
        }
    }

    // 7. Validar vínculo com âncora externa confiável, re-derivar bundle_digest_hex e verificar Ed25519.
    let bundle_pubkey_raw = get_str(root_obj, "public_key_hex", "bundle", &mut errors);
    let bundle_pubkey_lower = bundle_pubkey_raw.to_ascii_lowercase();
    if !is_nonzero_lower_hex(&bundle_pubkey_lower, 64) {
        push_rejection(
            &mut rejection_codes,
            &mut errors,
            REJECTION_UNTRUSTED_SIGNER_PUBKEY,
            "public_key_hex do pacote H5 inválido ou nulo",
        );
    } else if !constant_time_str_eq(&normalized_trusted, &bundle_pubkey_lower) {
        push_rejection(
            &mut rejection_codes,
            &mut errors,
            REJECTION_UNTRUSTED_SIGNER_PUBKEY,
            "public_key_hex do pacote H5 diverge da chave pública confiável fixada",
        );
    } else {
        checks_passed.push("public_key_trust_anchor".to_string());
    }

    let sig_hex = get_str(root_obj, "signature_hex", "bundle", &mut errors);
    if !is_nonzero_lower_hex(sig_hex, 128) {
        errors.push(
            "FAIL_CLOSED: signature_hex deve ter 128 hex minúsculos não nulos (64 bytes Ed25519)"
                .to_string(),
        );
    }

    if errors.is_empty() {
        match bundle_unsigned_cbor_bytes(root_obj) {
            Ok(unsigned_bytes) => {
                let expected_bundle_digest = blake3_domain_hex(DOMAIN_H5_BUNDLE, &unsigned_bytes);
                let claimed_bundle_digest =
                    get_str(root_obj, "bundle_digest_hex", "bundle", &mut errors);
                if !is_nonzero_lower_hex(claimed_bundle_digest, 64)
                    || !constant_time_str_eq(claimed_bundle_digest, &expected_bundle_digest)
                {
                    errors.push(
                        "FAIL_CLOSED: bundle_digest_hex diverge da projeção canônica do pacote H5"
                            .to_string(),
                    );
                } else {
                    checks_passed.push("bundle_digest_rederived".to_string());
                }

                match decode_lower_hex_exact::<64>(sig_hex) {
                    Ok(sig_bytes) => {
                        let signature = Signature::from_bytes(&sig_bytes);
                        if verifying_key
                            .verify_strict(&unsigned_bytes, &signature)
                            .is_ok()
                        {
                            checks_passed.push("ed25519_signature".to_string());
                        } else {
                            errors.push(
                                "FAIL_CLOSED: assinatura Ed25519 inválida para a chave pública confiável"
                                    .to_string(),
                            );
                        }
                    }
                    Err(err) => {
                        errors.push(format!("FAIL_CLOSED: signature_hex inválido: {err}"));
                    }
                }
            }
            Err(err) => {
                errors.push(format!(
                    "FAIL_CLOSED: falha ao codificar projeção canônica AKG-CBOR-v1 do bundle: {err}"
                ));
            }
        }
    }

    if !errors.is_empty() {
        return fail_verdict(
            errors,
            checks_passed,
            bundle_schema,
            bundle_digest_hint,
            rejection_codes,
        );
    }

    serde_json::json!({
        "schema": PHOTONIC_H5_VERDICT_SCHEMA,
        "status": "PASS",
        "bundle_schema": PHOTONIC_H5_BUNDLE_SCHEMA,
        "profile": profile,
        "bundle_digest_hex": bundle_digest_hint.unwrap_or(""),
        "act_digest_hex": expected_act_digest,
        "route_commitment_hex": expected_route_commitment,
        "h5_root_hex": claimed_h5_root,
        "checks_passed": checks_passed,
        "errors": [],
        "rejection_codes": [],
    })
}

// ---------------------------------------------------------------------------
// Contrato CLI único: --bundle, --trusted-pubkey-hex, --verdict-json
// ---------------------------------------------------------------------------

struct CliConfig {
    bundle_path: String,
    trusted_pubkey_hex: String,
    verdict_json_out: Option<String>,
    max_freshness_window_ns: u64,
}

enum CliError {
    MissingTrustedPubkey(String),
    InvalidArgs(String),
    InputTooLarge(String),
}

#[derive(Debug)]
enum BoundedReadError {
    TooLarge { max_bytes: u64 },
    Io(io::Error),
    InvalidUtf8(std::string::FromUtf8Error),
}

/// Lê no máximo `max_bytes` de um `Read` em tempo O(min(N, MAX)) e espaço O(min(N, MAX)),
/// falhando fechado com `BoundedReadError::TooLarge` caso a entrada exceda o teto.
fn read_bounded_utf8<R: Read>(reader: R, max_bytes: u64) -> Result<String, BoundedReadError> {
    let mut buf = Vec::new();
    let limit = max_bytes.saturating_add(1);
    reader
        .take(limit)
        .read_to_end(&mut buf)
        .map_err(BoundedReadError::Io)?;
    if (buf.len() as u64) > max_bytes {
        return Err(BoundedReadError::TooLarge { max_bytes });
    }
    String::from_utf8(buf).map_err(BoundedReadError::InvalidUtf8)
}

fn read_bounded_file_utf8(path: &str, max_bytes: u64) -> Result<String, BoundedReadError> {
    let file = fs::File::open(path).map_err(BoundedReadError::Io)?;
    read_bounded_utf8(file, max_bytes)
}

fn parse_cli_args(args: &[String]) -> Result<CliConfig, CliError> {
    let mut bundle_path: Option<String> = None;
    let mut trusted_pubkey_hex: Option<String> = None;
    let mut trusted_pubkey_file: Option<String> = None;
    let mut verdict_json_out: Option<String> = None;
    let mut max_freshness_window_ns: u64 = MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--bundle" => {
                i += 1;
                let val = args.get(i).ok_or_else(|| {
                    CliError::InvalidArgs("argumento ausente para --bundle".into())
                })?;
                bundle_path = Some(val.clone());
            }
            "--trusted-pubkey-hex" => {
                i += 1;
                let val = args.get(i).ok_or_else(|| {
                    CliError::MissingTrustedPubkey(
                        "argumento ausente para --trusted-pubkey-hex".into(),
                    )
                })?;
                trusted_pubkey_hex = Some(val.clone());
            }
            "--trusted-pubkey-file" => {
                i += 1;
                let val = args.get(i).ok_or_else(|| {
                    CliError::MissingTrustedPubkey(
                        "argumento ausente para --trusted-pubkey-file".into(),
                    )
                })?;
                trusted_pubkey_file = Some(val.clone());
            }
            "--verdict-json" => {
                if let Some(next) = args.get(i + 1) {
                    if !next.starts_with('-') {
                        i += 1;
                        verdict_json_out = Some(next.clone());
                    }
                }
            }
            "--max-freshness-window-ns" => {
                i += 1;
                let val = args.get(i).ok_or_else(|| {
                    CliError::InvalidArgs("argumento ausente para --max-freshness-window-ns".into())
                })?;
                max_freshness_window_ns = val.parse::<u64>().map_err(|err| {
                    CliError::InvalidArgs(format!(
                        "valor inválido para --max-freshness-window-ns '{val}': {err}"
                    ))
                })?;
            }
            "-h" | "--help" => {
                return Err(CliError::InvalidArgs(
                    "uso: photonic-h5-verifier --bundle <caminho|-> (--trusted-pubkey-hex <64hex> | --trusted-pubkey-file <caminho>) [--verdict-json [caminho]] [--max-freshness-window-ns <ns>]"
                        .to_string(),
                ));
            }
            other => {
                return Err(CliError::InvalidArgs(format!(
                    "argumento CLI desconhecido: {other}"
                )));
            }
        }
        i += 1;
    }

    let bundle = bundle_path
        .ok_or_else(|| CliError::InvalidArgs("parâmetro obrigatório ausente: --bundle".into()))?;

    let pubkey = match (trusted_pubkey_hex, trusted_pubkey_file) {
        (Some(hex_str), None) => hex_str,
        (None, Some(path)) => read_bounded_file_utf8(&path, MAX_TRUSTED_PUBKEY_FILE_BYTES)
            .map_err(|err| match err {
                BoundedReadError::TooLarge { max_bytes } => CliError::InputTooLarge(format!(
                    "arquivo --trusted-pubkey-file '{path}' excede o limite máximo de {max_bytes} bytes"
                )),
                BoundedReadError::Io(e) => CliError::MissingTrustedPubkey(format!(
                    "falha ao ler --trusted-pubkey-file '{path}': {e}"
                )),
                BoundedReadError::InvalidUtf8(e) => CliError::MissingTrustedPubkey(format!(
                    "arquivo --trusted-pubkey-file '{path}' não é UTF-8 válido: {e}"
                )),
            })?,
        (Some(_), Some(_)) => {
            return Err(CliError::InvalidArgs(
                "informe apenas --trusted-pubkey-hex OU --trusted-pubkey-file, não ambos"
                    .to_string(),
            ));
        }
        (None, None) => {
            return Err(CliError::MissingTrustedPubkey(
                "âncora externa obrigatória ausente (--trusted-pubkey-hex ou --trusted-pubkey-file)"
                    .to_string(),
            ));
        }
    };

    Ok(CliConfig {
        bundle_path: bundle,
        trusted_pubkey_hex: pubkey,
        verdict_json_out,
        max_freshness_window_ns,
    })
}

static ATOMIC_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn atomic_tmp_path(path: &str, seq: u64) -> String {
    format!("{path}.tmp.{}.{seq}", std::process::id())
}

fn sync_parent_dir(path: &str) -> Result<(), io::Error> {
    #[cfg(unix)]
    {
        let parent = match std::path::Path::new(path).parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => std::path::Path::new("."),
        };
        let dir = fs::File::open(parent)?;
        dir.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn write_atomic_file_with_tmp_path(
    path: &str,
    tmp_path: &str,
    payload: &[u8],
) -> Result<(), io::Error> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tmp_path)?;
    let write_result = (|| -> Result<(), io::Error> {
        file.write_all(payload)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_result {
        let _ = fs::remove_file(tmp_path);
        return Err(err);
    }
    drop(file);
    if let Err(err) = fs::rename(tmp_path, path) {
        let _ = fs::remove_file(tmp_path);
        return Err(err);
    }
    sync_parent_dir(path)?;
    Ok(())
}

fn write_atomic_file(path: &str, payload: &[u8]) -> Result<(), io::Error> {
    let seq = ATOMIC_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = atomic_tmp_path(path, seq);
    write_atomic_file_with_tmp_path(path, &tmp_path, payload)
}

fn emit_verdict(verdict: &Value, out_path: Option<&str>) -> Result<(), String> {
    let serialized = serde_json::to_string(verdict)
        .map_err(|err| format!("FAIL_CLOSED: falha ao serializar veredito JSON: {err}"))?;
    if let Some(path) = out_path {
        let payload = format!("{serialized}\n");
        if let Err(err) = write_atomic_file(path, payload.as_bytes()) {
            let msg = format!("FAIL_CLOSED: falha ao gravar --verdict-json em '{path}': {err}");
            eprintln!("{msg}");
            return Err(msg);
        }
    }
    println!("{serialized}");
    Ok(())
}

fn evaluate_cli<R: Read>(args: &[String], stdin: R) -> (Value, ExitCode) {
    let cfg = match parse_cli_args(args) {
        Ok(parsed) => parsed,
        Err(CliError::MissingTrustedPubkey(err)) => {
            let verdict = fail_verdict(
                vec![format!(
                    "FAIL_CLOSED [{REJECTION_TRUSTED_PUBKEY_MISSING}]: {err}"
                )],
                Vec::new(),
                None,
                None,
                vec![REJECTION_TRUSTED_PUBKEY_MISSING.to_string()],
            );
            let _ = emit_verdict(&verdict, None);
            return (verdict, ExitCode::from(1));
        }
        Err(CliError::InputTooLarge(err)) => {
            let verdict = fail_verdict(
                vec![format!("FAIL_CLOSED [{REJECTION_INPUT_TOO_LARGE}]: {err}")],
                Vec::new(),
                None,
                None,
                vec![REJECTION_INPUT_TOO_LARGE.to_string()],
            );
            let _ = emit_verdict(&verdict, None);
            return (verdict, ExitCode::from(1));
        }
        Err(CliError::InvalidArgs(err)) => {
            let verdict = fail_verdict(
                vec![format!("FAIL_CLOSED: {err}")],
                Vec::new(),
                None,
                None,
                Vec::new(),
            );
            let _ = emit_verdict(&verdict, None);
            return (verdict, ExitCode::from(1));
        }
    };

    let read_result = if cfg.bundle_path == "-" {
        read_bounded_utf8(stdin, MAX_H5_BUNDLE_BYTES)
    } else {
        read_bounded_file_utf8(&cfg.bundle_path, MAX_H5_BUNDLE_BYTES)
    };

    let raw_bundle = match read_result {
        Ok(content) => content,
        Err(BoundedReadError::TooLarge { max_bytes }) => {
            let source = if cfg.bundle_path == "-" {
                "stdin".to_string()
            } else {
                format!("arquivo de bundle '{}'", cfg.bundle_path)
            };
            let verdict = fail_verdict(
                vec![format!(
                    "FAIL_CLOSED [{REJECTION_INPUT_TOO_LARGE}]: {source} excede o limite máximo de {max_bytes} bytes"
                )],
                Vec::new(),
                None,
                None,
                vec![REJECTION_INPUT_TOO_LARGE.to_string()],
            );
            let _ = emit_verdict(&verdict, cfg.verdict_json_out.as_deref());
            return (verdict, ExitCode::from(1));
        }
        Err(BoundedReadError::Io(err)) => {
            let msg = if cfg.bundle_path == "-" {
                format!("FAIL_CLOSED: falha ao ler bundle via stdin: {err}")
            } else {
                format!(
                    "FAIL_CLOSED: falha ao ler arquivo de bundle '{}': {err}",
                    cfg.bundle_path
                )
            };
            let verdict = fail_verdict(vec![msg], Vec::new(), None, None, Vec::new());
            let _ = emit_verdict(&verdict, cfg.verdict_json_out.as_deref());
            return (verdict, ExitCode::from(1));
        }
        Err(BoundedReadError::InvalidUtf8(err)) => {
            let msg = if cfg.bundle_path == "-" {
                format!("FAIL_CLOSED: bundle via stdin não é UTF-8 válido: {err}")
            } else {
                format!(
                    "FAIL_CLOSED: arquivo de bundle '{}' não é UTF-8 válido: {err}",
                    cfg.bundle_path
                )
            };
            let verdict = fail_verdict(vec![msg], Vec::new(), None, None, Vec::new());
            let _ = emit_verdict(&verdict, cfg.verdict_json_out.as_deref());
            return (verdict, ExitCode::from(1));
        }
    };

    let verdict = verify_bundle_json_text_with_freshness_window(
        &raw_bundle,
        &cfg.trusted_pubkey_hex,
        cfg.max_freshness_window_ns,
    );
    let passed = verdict.get("status").and_then(Value::as_str) == Some("PASS");
    if let Err(err) = emit_verdict(&verdict, cfg.verdict_json_out.as_deref()) {
        let fail = fail_verdict(vec![err], Vec::new(), None, None, Vec::new());
        let _ = emit_verdict(&fail, None);
        return (verdict, ExitCode::from(1));
    }
    if passed {
        (verdict, ExitCode::SUCCESS)
    } else {
        (verdict, ExitCode::from(1))
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    evaluate_cli(&args, io::stdin()).1
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn build_signed_bundle_with_overrides(
        profile: &str,
        act_type: &str,
        wavelength_nm: u64,
        issued_at_ns_override: Option<u64>,
        captured_at_ns_override: Option<u64>,
        seed: [u8; 32],
    ) -> (Value, String) {
        let signing_key = SigningKey::from_bytes(&seed);
        let pubkey_hex = encode_hex_lower(&signing_key.verifying_key().to_bytes());
        let now_ns: u64 = 1_766_500_200_000_000_000;
        let sampled_at_ns: u64 = now_ns - 25_000_000;
        let freshness_ns: u64 = now_ns - 50_000_000;
        let issued_at_ns = issued_at_ns_override.unwrap_or(now_ns);
        let captured_at_ns = captured_at_ns_override.unwrap_or(now_ns);
        let policy_epoch: u64 = 12;
        let safety_plane_epoch: u64 = 4;
        let wavelength_id = "wl-1550-ch0";
        let switch_port = "sw-port-12";

        let descriptor = serde_json::json!({
            "act_id": format!("act-unit-{profile}"),
            "act_type": act_type,
            "ietf_profile": profile,
            "package_id": "pkg-cpo-01",
            "chiplet_id": "chiplet-tfln-01",
            "lane_id": "lane-1tbps-0",
            "wavelength_nm": wavelength_nm,
            "route": "fabric-east:pod-a->pod-b",
            "tenant": "tenant-alpha",
            "data_class": "confidential",
            "policy_epoch": policy_epoch,
            "freshness_ns": freshness_ns,
            "revocation_state": "ACTIVE",
            "nonce": "nonce-unit-0001",
            "power_bound_mw": 300u64,
            "thermal_bound_c": 75i64,
        });
        let act_digest_hex = blake3_domain_cbor_hex(DOMAIN_CANDIDATE_ACT, &descriptor).unwrap();
        let route_commitment_hex = compute_route_commitment_hex(
            &act_digest_hex,
            descriptor.as_object().unwrap(),
            wavelength_id,
            switch_port,
        )
        .unwrap();

        let finality_receipt = serde_json::json!({
            "act_id": descriptor["act_id"],
            "handle_id": "hdl-single-use-000001",
            "policy_epoch": policy_epoch,
            "safety_plane_epoch": safety_plane_epoch,
            "route_commitment_hex": route_commitment_hex,
            "wavelength_id": wavelength_id,
            "switch_port": switch_port,
            "route": descriptor["route"],
            "tenant": descriptor["tenant"],
            "issued_at_ns": issued_at_ns,
        });
        let receipt_digest_hex =
            compute_receipt_digest_hex(finality_receipt.as_object().unwrap()).unwrap();

        let hw_fp = encode_hex_lower(blake3::hash(b"hw-fp-unit").as_bytes());
        let mut gnmi_evidence = serde_json::json!({
            "stream_id": "gnmi-stream-cpo-01",
            "cadence_ms": 100u64,
            "sampled_at_ns": sampled_at_ns,
            "observed_at_now_ns": now_ns,
            "pre_fec_ber_e12": 12u64,
            "baseline_ber_e12": 10u64,
            "observation_window_secs": 86_400u64,
            "tfln_bias_drift_mv": 4i64,
            "max_tfln_bias_drift_mv": 15u64,
            "measured_power_mw": 250u64,
            "measured_temp_c": 64i64,
            "hardware_fingerprint_hex": hw_fp,
            "sample_digest_hex": "",
        });
        let sample_digest_hex =
            compute_gnmi_sample_digest_hex(gnmi_evidence.as_object().unwrap()).unwrap();
        gnmi_evidence["sample_digest_hex"] = Value::String(sample_digest_hex.clone());

        let egress_digest_hex = compute_egress_digest_hex(
            "fabric-east:pod-a->pod-b",
            "tenant-alpha",
            wavelength_id,
            switch_port,
        )
        .unwrap();
        let mut io_fingerprint = serde_json::json!({
            "tap_id": "optical-tap-east-04",
            "route": "fabric-east:pod-a->pod-b",
            "tenant": "tenant-alpha",
            "wavelength_id": wavelength_id,
            "switch_port": switch_port,
            "egress_digest_hex": egress_digest_hex,
            "receipt_digest_hex": receipt_digest_hex,
            "captured_at_ns": captured_at_ns,
            "fingerprint_digest_hex": "",
        });
        let fingerprint_digest_hex =
            compute_io_fingerprint_digest_hex(io_fingerprint.as_object().unwrap()).unwrap();
        io_fingerprint["fingerprint_digest_hex"] = Value::String(fingerprint_digest_hex.clone());

        let mut ring6_chain = serde_json::json!({
            "escalation_path": RING6_PHOTONIC_ESCALATION_PATH,
            "reconciliation_route": V1_H5_RECONCILIATION_ROUTE,
            "verdict": "admitted",
            "prefec_ber_status": "NOMINAL",
            "bias_drift_status": "NOMINAL",
            "policy_epoch": policy_epoch,
            "safety_plane_epoch": safety_plane_epoch,
            "chain_digest_hex": "",
        });
        let ring6_digest_hex = compute_ring6_chain_digest_hex(
            ring6_chain.as_object().unwrap(),
            &sample_digest_hex,
            &fingerprint_digest_hex,
            &receipt_digest_hex,
        )
        .unwrap();
        ring6_chain["chain_digest_hex"] = Value::String(ring6_digest_hex);

        let (payload_digest_hex, policy_digest_hex, record_hash_hex, causal_parents_hex) =
            compute_v1_envelope_hashes(
                V1_FINALITY_KIND,
                &act_digest_hex,
                policy_epoch,
                safety_plane_epoch,
                wavelength_id,
                switch_port,
                &sample_digest_hex,
                &fingerprint_digest_hex,
                &receipt_digest_hex,
            )
            .unwrap();

        let v1_envelope = serde_json::json!({
            "record_hash_hex": record_hash_hex,
            "kind": V1_FINALITY_KIND,
            "subject_hex": act_digest_hex,
            "payload_digest_hex": payload_digest_hex,
            "policy_digest_hex": policy_digest_hex,
            "causal_parents_hex": causal_parents_hex,
        });

        let mmr_leaf_index: u64 = 0;
        let mmr_root_hex = encode_hex_lower(blake3::hash(b"mmr-root-unit").as_bytes());
        let h5_root_hex = compute_h5_root_hex(
            &record_hash_hex,
            mmr_leaf_index,
            &mmr_root_hex,
            policy_epoch,
            safety_plane_epoch,
        )
        .unwrap();

        let mut bundle = serde_json::json!({
            "schema": PHOTONIC_H5_BUNDLE_SCHEMA,
            "profile": profile,
            "descriptor": descriptor,
            "finality_receipt": finality_receipt,
            "gnmi_evidence": gnmi_evidence,
            "io_fingerprint": io_fingerprint,
            "ring6_chain": ring6_chain,
            "v1_envelope": v1_envelope,
            "mmr_leaf_index": mmr_leaf_index,
            "mmr_root_hex": mmr_root_hex,
            "h5_root_hex": h5_root_hex,
            "act_digest_hex": act_digest_hex,
            "receipt_digest_hex": receipt_digest_hex,
            "bundle_digest_hex": "",
            "public_key_hex": pubkey_hex,
            "signature_hex": "",
        });

        let unsigned_bytes = bundle_unsigned_cbor_bytes(bundle.as_object().unwrap()).unwrap();
        let bundle_digest_hex = blake3_domain_hex(DOMAIN_H5_BUNDLE, &unsigned_bytes);
        let sig_hex = encode_hex_lower(&signing_key.sign(&unsigned_bytes).to_bytes());
        bundle["bundle_digest_hex"] = Value::String(bundle_digest_hex);
        bundle["signature_hex"] = Value::String(sig_hex);
        (bundle, pubkey_hex)
    }

    fn build_valid_bundle(profile: &str, seed: [u8; 32]) -> (Value, String) {
        build_signed_bundle_with_overrides(profile, "ACTIVATE_OPTICAL_LINK", 1550, None, None, seed)
    }

    #[test]
    fn accepts_valid_bundles_for_all_ietf_profiles() {
        for profile in ALLOWED_IETF_PROFILES {
            let (bundle, pubkey) = build_valid_bundle(profile, [7u8; 32]);
            let verdict = verify_bundle_json_text(&bundle.to_string(), &pubkey);
            assert_eq!(verdict["status"], "PASS", "perfil {profile}: {verdict}");
            assert_eq!(verdict["schema"], PHOTONIC_H5_VERDICT_SCHEMA);
            assert_eq!(verdict["act_digest_hex"], bundle["act_digest_hex"]);
            assert_eq!(
                verdict["route_commitment_hex"],
                bundle["finality_receipt"]["route_commitment_hex"]
            );
            assert_eq!(verdict["h5_root_hex"], bundle["h5_root_hex"]);
        }
    }

    #[test]
    fn rejects_duplicate_json_keys_and_unknown_fields_fail_closed() {
        let (bundle, pubkey) = build_valid_bundle("IETF-204", [7u8; 32]);
        let raw = bundle.to_string();
        let dup = format!(r#"{{"schema":"rogue",{}"#, &raw[1..]);
        let verdict = verify_bundle_json_text(&dup, &pubkey);
        assert_eq!(verdict["status"], "FAIL_CLOSED");

        let mut with_extra = bundle;
        with_extra
            .as_object_mut()
            .unwrap()
            .insert("unknown_field".to_string(), Value::Bool(true));
        let verdict_extra = verify_bundle_json_text(&with_extra.to_string(), &pubkey);
        assert_eq!(verdict_extra["status"], "FAIL_CLOSED");
    }

    #[test]
    fn rejects_missing_or_untrusted_pubkey_and_expired_freshness() {
        let (bundle, pubkey) = build_valid_bundle("IETF-205", [9u8; 32]);

        let verdict_missing = verify_bundle_json_text(&bundle.to_string(), "");
        assert_eq!(verdict_missing["status"], "FAIL_CLOSED");
        assert!(verdict_missing["rejection_codes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == REJECTION_TRUSTED_PUBKEY_MISSING));

        let (_, other_pub) = build_valid_bundle("IETF-205", [2u8; 32]);
        let verdict_untrusted = verify_bundle_json_text(&bundle.to_string(), &other_pub);
        assert_eq!(verdict_untrusted["status"], "FAIL_CLOSED");
        assert!(verdict_untrusted["rejection_codes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == REJECTION_UNTRUSTED_SIGNER_PUBKEY));

        let mut expired = bundle.clone();
        let now_ns = expired["gnmi_evidence"]["observed_at_now_ns"]
            .as_u64()
            .unwrap();
        expired["descriptor"]["freshness_ns"] = Value::from(now_ns + 1);
        let verdict_expired = verify_bundle_json_text(&expired.to_string(), &pubkey);
        assert_eq!(verdict_expired["status"], "FAIL_CLOSED");
        assert!(verdict_expired["rejection_codes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == REJECTION_FRESHNESS_EXPIRED));

        let mut aged = bundle;
        aged["descriptor"]["freshness_ns"] =
            Value::from(now_ns - MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS - 1);
        let verdict_aged = verify_bundle_json_text(&aged.to_string(), &pubkey);
        assert_eq!(verdict_aged["status"], "FAIL_CLOSED");
        assert!(verdict_aged["rejection_codes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == REJECTION_FRESHNESS_EXPIRED));
    }

    #[test]
    fn rejects_stale_gnmi_phot_i12_violation_and_signature_tampering() {
        let (bundle, pubkey) = build_valid_bundle("Optical-Lane-Activation", [11u8; 32]);

        // gNMI stale (> 100 ms)
        let mut stale = bundle.clone();
        let now_ns = stale["gnmi_evidence"]["observed_at_now_ns"]
            .as_u64()
            .unwrap();
        stale["gnmi_evidence"]["sampled_at_ns"] = Value::from(now_ns - GNMI_MAX_AGE_NS - 1);
        assert_eq!(
            verify_bundle_json_text(&stale.to_string(), &pubkey)["status"],
            "FAIL_CLOSED"
        );

        // PHOT-I12 tripwire (>= 1 década/dia)
        let mut phot_i12 = bundle.clone();
        phot_i12["gnmi_evidence"]["pre_fec_ber_e12"] = Value::from(100u64);
        assert_eq!(
            verify_bundle_json_text(&phot_i12.to_string(), &pubkey)["status"],
            "FAIL_CLOSED"
        );

        // Assinatura adulterada
        let mut bad_sig = bundle;
        let sig_str = bad_sig["signature_hex"].as_str().unwrap().to_string();
        let mut sig_bytes = decode_lower_hex_exact::<64>(&sig_str).unwrap();
        sig_bytes[0] ^= 0xff;
        bad_sig["signature_hex"] = Value::String(encode_hex_lower(&sig_bytes));
        assert_eq!(
            verify_bundle_json_text(&bad_sig.to_string(), &pubkey)["status"],
            "FAIL_CLOSED"
        );
    }

    #[test]
    fn cli_parses_canonical_flags_and_requires_trusted_pubkey() {
        let args: Vec<String> = vec![
            "--bundle".into(),
            "-".into(),
            "--trusted-pubkey-hex".into(),
            "a".repeat(64),
            "--verdict-json".into(),
        ];
        let cfg = parse_cli_args(&args).ok().expect("flags canônicas válidas");
        assert_eq!(cfg.bundle_path, "-");
        assert_eq!(cfg.trusted_pubkey_hex, "a".repeat(64));
        assert!(cfg.verdict_json_out.is_none());

        let args_with_out: Vec<String> = vec![
            "--bundle".into(),
            "bundle.json".into(),
            "--trusted-pubkey-hex".into(),
            "b".repeat(64),
            "--verdict-json".into(),
            "/tmp/verdict.json".into(),
        ];
        let cfg2 = parse_cli_args(&args_with_out)
            .ok()
            .expect("flags com saída em arquivo válidas");
        assert_eq!(cfg2.verdict_json_out.as_deref(), Some("/tmp/verdict.json"));

        let missing_pk: Vec<String> = vec!["--bundle".into(), "-".into()];
        assert!(matches!(
            parse_cli_args(&missing_pk),
            Err(CliError::MissingTrustedPubkey(_))
        ));
    }

    #[test]
    fn rejects_expired_descriptor_age_above_ceiling() {
        let (mut bundle, pubkey) = build_valid_bundle("IETF-204", [13u8; 32]);
        let oversized = verify_bundle_json_text_with_freshness_window(
            &serde_json::to_string(&bundle).unwrap(),
            &pubkey,
            MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS + 1,
        );
        assert_eq!(oversized["status"], "FAIL_CLOSED", "{oversized}");
        assert!(
            oversized["rejection_codes"]
                .as_array()
                .expect("rejection_codes deve ser array")
                .iter()
                .any(|c| c == REJECTION_FRESHNESS_EXPIRED),
            "esperado código FRESHNESS_EXPIRED para janela acima do teto: {oversized}"
        );

        bundle["descriptor"]["freshness_ns"] = Value::from(1u64);
        let verdict = verify_bundle_json_text(&serde_json::to_string(&bundle).unwrap(), &pubkey);
        assert_eq!(verdict["status"], "FAIL_CLOSED", "{verdict}");
        let codes = verdict["rejection_codes"]
            .as_array()
            .expect("rejection_codes deve ser array");
        assert!(
            codes.iter().any(|c| c == REJECTION_FRESHNESS_EXPIRED),
            "esperado código FRESHNESS_EXPIRED: {verdict}"
        );
    }

    fn resign_bundle_with_mutations(
        profile: &str,
        seed: [u8; 32],
        mutate: impl FnOnce(&mut Value),
    ) -> (Value, String) {
        let signing_key = SigningKey::from_bytes(&seed);
        let (mut bundle, pubkey_hex) = build_valid_bundle(profile, seed);
        mutate(&mut bundle);

        let policy_epoch = bundle["descriptor"]["policy_epoch"].as_u64().unwrap();
        let safety_plane_epoch = bundle["finality_receipt"]["safety_plane_epoch"]
            .as_u64()
            .unwrap();
        let wavelength_id = bundle["finality_receipt"]["wavelength_id"]
            .as_str()
            .unwrap()
            .to_string();
        let switch_port = bundle["finality_receipt"]["switch_port"]
            .as_str()
            .unwrap()
            .to_string();
        let route = bundle["descriptor"]["route"].as_str().unwrap().to_string();
        let tenant = bundle["descriptor"]["tenant"].as_str().unwrap().to_string();

        let act_digest_hex =
            blake3_domain_cbor_hex(DOMAIN_CANDIDATE_ACT, &bundle["descriptor"]).unwrap();
        let route_commitment_hex = compute_route_commitment_hex(
            &act_digest_hex,
            bundle["descriptor"].as_object().unwrap(),
            &wavelength_id,
            &switch_port,
        )
        .unwrap();
        bundle["finality_receipt"]["route_commitment_hex"] = Value::String(route_commitment_hex);
        let receipt_digest_hex =
            compute_receipt_digest_hex(bundle["finality_receipt"].as_object().unwrap()).unwrap();

        let sample_digest_hex =
            compute_gnmi_sample_digest_hex(bundle["gnmi_evidence"].as_object().unwrap()).unwrap();
        bundle["gnmi_evidence"]["sample_digest_hex"] = Value::String(sample_digest_hex.clone());

        let egress_digest_hex =
            compute_egress_digest_hex(&route, &tenant, &wavelength_id, &switch_port).unwrap();
        bundle["io_fingerprint"]["egress_digest_hex"] = Value::String(egress_digest_hex);
        bundle["io_fingerprint"]["receipt_digest_hex"] = Value::String(receipt_digest_hex.clone());
        let fingerprint_digest_hex =
            compute_io_fingerprint_digest_hex(bundle["io_fingerprint"].as_object().unwrap())
                .unwrap();
        bundle["io_fingerprint"]["fingerprint_digest_hex"] =
            Value::String(fingerprint_digest_hex.clone());

        let ring6_digest_hex = compute_ring6_chain_digest_hex(
            bundle["ring6_chain"].as_object().unwrap(),
            &sample_digest_hex,
            &fingerprint_digest_hex,
            &receipt_digest_hex,
        )
        .unwrap();
        bundle["ring6_chain"]["chain_digest_hex"] = Value::String(ring6_digest_hex);

        let (payload_digest_hex, policy_digest_hex, record_hash_hex, causal_parents_hex) =
            compute_v1_envelope_hashes(
                V1_FINALITY_KIND,
                &act_digest_hex,
                policy_epoch,
                safety_plane_epoch,
                &wavelength_id,
                &switch_port,
                &sample_digest_hex,
                &fingerprint_digest_hex,
                &receipt_digest_hex,
            )
            .unwrap();
        bundle["v1_envelope"]["subject_hex"] = Value::String(act_digest_hex.clone());
        bundle["v1_envelope"]["payload_digest_hex"] = Value::String(payload_digest_hex);
        bundle["v1_envelope"]["policy_digest_hex"] = Value::String(policy_digest_hex);
        bundle["v1_envelope"]["record_hash_hex"] = Value::String(record_hash_hex.clone());
        bundle["v1_envelope"]["causal_parents_hex"] = serde_json::json!(causal_parents_hex);

        let mmr_leaf_index = bundle["mmr_leaf_index"].as_u64().unwrap();
        let mmr_root_hex = bundle["mmr_root_hex"].as_str().unwrap().to_string();
        let h5_root_hex = compute_h5_root_hex(
            &record_hash_hex,
            mmr_leaf_index,
            &mmr_root_hex,
            policy_epoch,
            safety_plane_epoch,
        )
        .unwrap();
        bundle["h5_root_hex"] = Value::String(h5_root_hex);
        bundle["act_digest_hex"] = Value::String(act_digest_hex);
        bundle["receipt_digest_hex"] = Value::String(receipt_digest_hex);

        let unsigned_bytes = bundle_unsigned_cbor_bytes(bundle.as_object().unwrap()).unwrap();
        let bundle_digest_hex = blake3_domain_hex(DOMAIN_H5_BUNDLE, &unsigned_bytes);
        let sig_hex = encode_hex_lower(&signing_key.sign(&unsigned_bytes).to_bytes());
        bundle["bundle_digest_hex"] = Value::String(bundle_digest_hex);
        bundle["signature_hex"] = Value::String(sig_hex);
        (bundle, pubkey_hex)
    }

    #[test]
    fn enforces_ietf_profile_preconditions_on_signed_bundles() {
        // Limites válidos de IETF-204 (1260 nm e 1625 nm) e IETF-205 com RECONFIGURE_OPTICAL_ROUTE.
        for (profile, act_type, wavelength_nm) in [
            ("IETF-204", "ACTIVATE_OPTICAL_LINK", 1260u64),
            ("IETF-204", "RECONFIGURE_OPTICAL_ROUTE", 1625u64),
            ("IETF-205", "RECONFIGURE_OPTICAL_ROUTE", 1550u64),
            ("Optical-Lane-Activation", "ACTIVATE_OPTICAL_LINK", 1550u64),
        ] {
            let (bundle, pubkey) = resign_bundle_with_mutations(profile, [17u8; 32], |b| {
                b["descriptor"]["act_type"] = Value::String(act_type.to_string());
                b["descriptor"]["wavelength_nm"] = Value::from(wavelength_nm);
            });
            let verdict = verify_bundle_json_text(&bundle.to_string(), &pubkey);
            assert_eq!(
                verdict["status"], "PASS",
                "caso válido ({profile}, {act_type}, {wavelength_nm} nm) deve passar: {verdict}"
            );
        }

        // Vetores inválidos assinados com chave confiável: devem falhar fechado com IETF_PROFILE_NOT_ALLOWED.
        for (profile, act_type, wavelength_nm) in [
            ("IETF-204", "ACTIVATE_OPTICAL_LINK", 1259u64),
            ("IETF-204", "RECONFIGURE_OPTICAL_ROUTE", 1626u64),
            ("IETF-204", "DEACTIVATE_OPTICAL_LINK", 1550u64),
            ("IETF-205", "DEACTIVATE_OPTICAL_LINK", 1550u64),
            (
                "Optical-Lane-Activation",
                "RECONFIGURE_OPTICAL_ROUTE",
                1550u64,
            ),
            (
                "Optical-Lane-Activation",
                "DEACTIVATE_OPTICAL_LINK",
                1550u64,
            ),
        ] {
            let (bundle, pubkey) = resign_bundle_with_mutations(profile, [19u8; 32], |b| {
                b["descriptor"]["act_type"] = Value::String(act_type.to_string());
                b["descriptor"]["wavelength_nm"] = Value::from(wavelength_nm);
            });
            let verdict = verify_bundle_json_text(&bundle.to_string(), &pubkey);
            assert_eq!(
                verdict["status"], "FAIL_CLOSED",
                "caso inválido ({profile}, {act_type}, {wavelength_nm} nm) deve falhar fechado: {verdict}"
            );
            assert!(
                verdict["rejection_codes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|c| c == REJECTION_IETF_PROFILE_NOT_ALLOWED),
                "esperado {REJECTION_IETF_PROFILE_NOT_ALLOWED} para ({profile}, {act_type}, {wavelength_nm}): {verdict}"
            );
        }
    }

    #[test]
    fn enforces_temporal_coherence_on_signed_bundles() {
        let now_ns: u64 = 1_766_500_200_000_000_000;
        let sampled_at_ns: u64 = now_ns - 25_000_000;
        let freshness_ns: u64 = now_ns - 50_000_000;

        let cases = [
            (
                "issued_at_ns precede freshness_ns",
                "finality_receipt",
                "issued_at_ns",
                freshness_ns - 1,
            ),
            (
                "issued_at_ns precede sampled_at_ns",
                "finality_receipt",
                "issued_at_ns",
                sampled_at_ns - 1,
            ),
            (
                "issued_at_ns futuro além de observed_at_now_ns",
                "finality_receipt",
                "issued_at_ns",
                now_ns + 1,
            ),
            (
                "captured_at_ns precede freshness_ns",
                "io_fingerprint",
                "captured_at_ns",
                freshness_ns - 1,
            ),
            (
                "captured_at_ns precede sampled_at_ns",
                "io_fingerprint",
                "captured_at_ns",
                sampled_at_ns - 1,
            ),
            (
                "captured_at_ns futuro além de observed_at_now_ns",
                "io_fingerprint",
                "captured_at_ns",
                now_ns + 1,
            ),
            (
                "sampled_at_ns futuro além de observed_at_now_ns",
                "gnmi_evidence",
                "sampled_at_ns",
                now_ns + 1,
            ),
        ];

        for (label, section, field, value) in cases {
            let (bundle, pubkey) = resign_bundle_with_mutations("IETF-204", [23u8; 32], |b| {
                b[section][field] = Value::from(value);
            });
            let verdict = verify_bundle_json_text(&bundle.to_string(), &pubkey);
            assert_eq!(
                verdict["status"], "FAIL_CLOSED",
                "violação temporal '{label}' deve falhar fechado: {verdict}"
            );
            assert!(
                verdict["rejection_codes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|c| c == REJECTION_TIMESTAMP_INCOHERENT),
                "esperado {REJECTION_TIMESTAMP_INCOHERENT} para '{label}': {verdict}"
            );
        }
    }

    #[test]
    fn rejects_ietf_profile_precondition_mismatch_and_incoherent_receipt_or_tap_timestamps() {
        let seed = [17u8; 32];
        let now_ns: u64 = 1_766_500_200_000_000_000;
        let sampled_at_ns: u64 = now_ns - 25_000_000;
        let freshness_ns: u64 = now_ns - 50_000_000;

        // 1. IETF-204 fora da faixa óptica 1260..=1625 nm (1259 e 1626) e ato DEACTIVATE_OPTICAL_LINK.
        for (wavelength_nm, act_type, desc) in [
            (1259u64, "ACTIVATE_OPTICAL_LINK", "IETF-204 < 1260 nm"),
            (1626u64, "RECONFIGURE_OPTICAL_ROUTE", "IETF-204 > 1625 nm"),
            (1550u64, "DEACTIVATE_OPTICAL_LINK", "IETF-204 DEACTIVATE"),
        ] {
            let (bundle, pubkey) = build_signed_bundle_with_overrides(
                "IETF-204",
                act_type,
                wavelength_nm,
                None,
                None,
                seed,
            );
            let verdict = verify_bundle_json_text(&bundle.to_string(), &pubkey);
            assert_eq!(verdict["status"], "FAIL_CLOSED", "{desc}: {verdict}");
            assert!(
                verdict["rejection_codes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|c| c == REJECTION_IETF_PROFILE_NOT_ALLOWED),
                "{desc} deve emitir {REJECTION_IETF_PROFILE_NOT_ALLOWED}: {verdict}"
            );
        }

        // 2. IETF-205 com ato DEACTIVATE_OPTICAL_LINK deve falhar com IETF_PROFILE_NOT_ALLOWED.
        let (ietf205_bad, pubkey) = build_signed_bundle_with_overrides(
            "IETF-205",
            "DEACTIVATE_OPTICAL_LINK",
            1550,
            None,
            None,
            seed,
        );
        let verdict_205 = verify_bundle_json_text(&ietf205_bad.to_string(), &pubkey);
        assert_eq!(verdict_205["status"], "FAIL_CLOSED", "{verdict_205}");
        assert!(
            verdict_205["rejection_codes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c == REJECTION_IETF_PROFILE_NOT_ALLOWED),
            "IETF-205 DEACTIVATE deve emitir {REJECTION_IETF_PROFILE_NOT_ALLOWED}: {verdict_205}"
        );

        // 3. Optical-Lane-Activation com RECONFIGURE_OPTICAL_ROUTE deve falhar com IETF_PROFILE_NOT_ALLOWED.
        let (ola_bad, pubkey) = build_signed_bundle_with_overrides(
            "Optical-Lane-Activation",
            "RECONFIGURE_OPTICAL_ROUTE",
            1550,
            None,
            None,
            seed,
        );
        let verdict_ola = verify_bundle_json_text(&ola_bad.to_string(), &pubkey);
        assert_eq!(verdict_ola["status"], "FAIL_CLOSED", "{verdict_ola}");
        assert!(
            verdict_ola["rejection_codes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c == REJECTION_IETF_PROFILE_NOT_ALLOWED),
            "Optical-Lane-Activation RECONFIGURE deve emitir {REJECTION_IETF_PROFILE_NOT_ALLOWED}: {verdict_ola}"
        );

        // 4. Coerência temporal de finality_receipt.issued_at_ns e io_fingerprint.captured_at_ns.
        for (issued_override, captured_override, desc) in [
            (Some(freshness_ns - 1), None, "issued_at_ns < freshness_ns"),
            (
                Some(now_ns + GNMI_MAX_AGE_NS + 1),
                None,
                "issued_at_ns > observed_at_now_ns + GNMI_MAX_AGE_NS",
            ),
            (
                None,
                Some(sampled_at_ns - 1),
                "captured_at_ns < sampled_at_ns",
            ),
            (
                None,
                Some(freshness_ns - 1),
                "captured_at_ns < freshness_ns",
            ),
            (
                None,
                Some(now_ns + GNMI_MAX_AGE_NS + 1),
                "captured_at_ns > observed_at_now_ns + GNMI_MAX_AGE_NS",
            ),
        ] {
            let (bundle, pubkey) = build_signed_bundle_with_overrides(
                "IETF-204",
                "RECONFIGURE_OPTICAL_ROUTE",
                1550,
                issued_override,
                captured_override,
                seed,
            );
            let verdict = verify_bundle_json_text(&bundle.to_string(), &pubkey);
            assert_eq!(verdict["status"], "FAIL_CLOSED", "{desc}: {verdict}");
            assert!(
                verdict["rejection_codes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|c| c == REJECTION_TIMESTAMP_INCOHERENT),
                "{desc} deve emitir {REJECTION_TIMESTAMP_INCOHERENT}: {verdict}"
            );
        }

        // 5. |issued_at_ns - observed_at_now_ns| > max_freshness_window_ns customizado.
        let (tight_bundle, pubkey) = build_signed_bundle_with_overrides(
            "IETF-205",
            "ACTIVATE_OPTICAL_LINK",
            1550,
            Some(now_ns + 70_000_000),
            None,
            seed,
        );
        let verdict_tight = verify_bundle_json_text_with_freshness_window(
            &tight_bundle.to_string(),
            &pubkey,
            60_000_000,
        );
        assert_eq!(verdict_tight["status"], "FAIL_CLOSED", "{verdict_tight}");
        assert!(
            verdict_tight["rejection_codes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c == REJECTION_TIMESTAMP_INCOHERENT),
            "issued_at_ns fora de max_freshness_window_ns deve emitir {REJECTION_TIMESTAMP_INCOHERENT}: {verdict_tight}"
        );
    }

    #[test]
    fn rejects_oversized_bundle_and_pubkey_fail_closed() {
        let pid = std::process::id();
        let tmp_dir = env::temp_dir();

        // 1. Limite exato aceito e limite + 1 rejeitado em read_bounded_utf8.
        let exact_pubkey = "a".repeat(MAX_TRUSTED_PUBKEY_FILE_BYTES as usize);
        assert_eq!(
            read_bounded_utf8(
                io::Cursor::new(exact_pubkey.as_bytes()),
                MAX_TRUSTED_PUBKEY_FILE_BYTES,
            )
            .expect("tamanho exato deve ser aceito")
            .len(),
            MAX_TRUSTED_PUBKEY_FILE_BYTES as usize
        );
        let bounded_err = read_bounded_utf8(io::repeat(b'a'), MAX_H5_BUNDLE_BYTES);
        assert!(matches!(
            bounded_err,
            Err(BoundedReadError::TooLarge {
                max_bytes: MAX_H5_BUNDLE_BYTES
            })
        ));

        // 2. CLI via stdin rejeita bundle acima do limite com FAIL_CLOSED + INPUT_TOO_LARGE e grava veredito.
        let verdict_stdin_path = tmp_dir.join(format!("photonic-h5-verdict-stdin-{pid}.json"));
        let args_stdin: Vec<String> = vec![
            "--bundle".into(),
            "-".into(),
            "--trusted-pubkey-hex".into(),
            "a".repeat(64),
            "--verdict-json".into(),
            verdict_stdin_path.to_string_lossy().into_owned(),
        ];
        let (verdict_bundle, exit_bundle) = evaluate_cli(&args_stdin, io::repeat(b'a'));
        assert_eq!(exit_bundle, ExitCode::from(1));
        assert_eq!(verdict_bundle["status"], "FAIL_CLOSED", "{verdict_bundle}");
        assert!(
            verdict_bundle["rejection_codes"]
                .as_array()
                .expect("rejection_codes deve ser array")
                .iter()
                .any(|c| c == REJECTION_INPUT_TOO_LARGE),
            "bundle excedendo MAX_H5_BUNDLE_BYTES deve emitir {REJECTION_INPUT_TOO_LARGE}: {verdict_bundle}"
        );
        let stdin_verdict_raw =
            fs::read_to_string(&verdict_stdin_path).expect("veredito JSON de stdin gravado");
        let stdin_verdict: Value =
            serde_json::from_str(&stdin_verdict_raw).expect("veredito JSON válido");
        assert_eq!(stdin_verdict["status"], "FAIL_CLOSED");
        let _ = fs::remove_file(&verdict_stdin_path);

        // 3. CLI rejeita --trusted-pubkey-file com MAX_TRUSTED_PUBKEY_FILE_BYTES + 1 bytes.
        let oversized_pk_path = tmp_dir.join(format!("photonic-h5-oversized-pubkey-{pid}.txt"));
        let oversized_pk_bytes = vec![b'a'; (MAX_TRUSTED_PUBKEY_FILE_BYTES + 1) as usize];
        fs::write(&oversized_pk_path, &oversized_pk_bytes)
            .expect("gravação de arquivo temporário de pubkey");

        let args_pk: Vec<String> = vec![
            "--bundle".into(),
            "-".into(),
            "--trusted-pubkey-file".into(),
            oversized_pk_path.to_string_lossy().into_owned(),
        ];
        assert!(matches!(
            parse_cli_args(&args_pk),
            Err(CliError::InputTooLarge(_))
        ));
        let (verdict_pk, exit_pk) = evaluate_cli(&args_pk, io::empty());
        let _ = fs::remove_file(&oversized_pk_path);

        assert_eq!(exit_pk, ExitCode::from(1));
        assert_eq!(verdict_pk["status"], "FAIL_CLOSED", "{verdict_pk}");
        assert!(
            verdict_pk["rejection_codes"]
                .as_array()
                .expect("rejection_codes deve ser array")
                .iter()
                .any(|c| c == REJECTION_INPUT_TOO_LARGE),
            "pubkey excedendo MAX_TRUSTED_PUBKEY_FILE_BYTES deve emitir {REJECTION_INPUT_TOO_LARGE}: {verdict_pk}"
        );

        // 4. --bundle <arquivo> acima de MAX_H5_BUNDLE_BYTES falha fechado e grava veredito INPUT_TOO_LARGE.
        let oversized_bundle_path =
            tmp_dir.join(format!("photonic-h5-oversized-bundle-{pid}.json"));
        let verdict_file_path = tmp_dir.join(format!("photonic-h5-verdict-file-{pid}.json"));
        let oversized_bundle = vec![b' '; (MAX_H5_BUNDLE_BYTES + 1) as usize];
        fs::write(&oversized_bundle_path, &oversized_bundle)
            .expect("gravar arquivo temporário de bundle");
        let file_args: Vec<String> = vec![
            "--bundle".into(),
            oversized_bundle_path.to_string_lossy().into_owned(),
            "--trusted-pubkey-hex".into(),
            "a".repeat(64),
            "--verdict-json".into(),
            verdict_file_path.to_string_lossy().into_owned(),
        ];
        let (verdict_file, exit_file) = evaluate_cli(&file_args, io::empty());
        assert_eq!(exit_file, ExitCode::from(1));
        assert_eq!(verdict_file["status"], "FAIL_CLOSED", "{verdict_file}");
        let file_verdict_raw =
            fs::read_to_string(&verdict_file_path).expect("veredito JSON de arquivo gravado");
        let file_verdict: Value =
            serde_json::from_str(&file_verdict_raw).expect("veredito JSON válido");
        assert_eq!(file_verdict["status"], "FAIL_CLOSED");
        assert!(file_verdict["rejection_codes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == REJECTION_INPUT_TOO_LARGE));
        let _ = fs::remove_file(&oversized_bundle_path);
        let _ = fs::remove_file(&verdict_file_path);
    }

    #[test]
    fn fails_closed_when_verdict_json_path_is_unwritable() {
        let (bundle, pubkey) = build_valid_bundle("IETF-204", [42u8; 32]);
        let bundle_raw = bundle.to_string();
        let verdict = verify_bundle_json_text(&bundle_raw, &pubkey);
        assert_eq!(verdict["status"], "PASS");

        // 1. emit_verdict deve retornar Err com FAIL_CLOSED ao falhar na gravação de --verdict-json.
        let unwritable_path = env::temp_dir()
            .join(format!(
                "photonic-h5-nonexistent-dir-{}",
                std::process::id()
            ))
            .join("verdict.json");
        let unwritable_str = unwritable_path.to_string_lossy().into_owned();
        let emit_err = emit_verdict(&verdict, Some(&unwritable_str))
            .expect_err("emit_verdict deve falhar fechado quando o caminho não é gravável");
        assert!(
            emit_err.contains("FAIL_CLOSED") && emit_err.contains("--verdict-json"),
            "mensagem de erro inesperada: {emit_err}"
        );

        // 2. Caminho inexistente em --verdict-json deve retornar ExitCode != 0 mesmo para bundle PASS.
        let args_unwritable: Vec<String> = vec![
            "--bundle".into(),
            "-".into(),
            "--trusted-pubkey-hex".into(),
            pubkey.clone(),
            "--verdict-json".into(),
            unwritable_str,
        ];
        let (verdict_unwritable, exit_unwritable) =
            evaluate_cli(&args_unwritable, bundle_raw.as_bytes());
        assert_eq!(
            verdict_unwritable["status"], "PASS",
            "bundle de entrada deve ser válido: {verdict_unwritable}"
        );
        assert_eq!(
            exit_unwritable,
            ExitCode::from(1),
            "falha ao gravar --verdict-json deve retornar exit code != 0 (fail-closed)"
        );
        assert!(!unwritable_path.exists());

        // 3. Caminho gravável deve persistir atomicamente sem deixar arquivo .tmp.<pid> órfão.
        let writable_path = env::temp_dir().join(format!(
            "photonic-h5-atomic-verdict-{}.json",
            std::process::id()
        ));
        let writable_str = writable_path.to_string_lossy().into_owned();
        let tmp_path = format!("{writable_str}.tmp.{}", std::process::id());
        let args_writable: Vec<String> = vec![
            "--bundle".into(),
            "-".into(),
            "--trusted-pubkey-hex".into(),
            pubkey,
            "--verdict-json".into(),
            writable_str.clone(),
        ];
        let (verdict_ok, exit_ok) = evaluate_cli(&args_writable, bundle_raw.as_bytes());
        assert_eq!(verdict_ok["status"], "PASS", "{verdict_ok}");
        assert_eq!(exit_ok, ExitCode::SUCCESS);
        assert!(writable_path.is_file());
        assert!(!std::path::Path::new(&tmp_path).exists());

        let persisted: Value =
            serde_json::from_str(&fs::read_to_string(&writable_path).expect("leitura do veredito"))
                .expect("JSON válido no arquivo de veredito");
        assert_eq!(persisted["status"], "PASS");
        let _ = fs::remove_file(&writable_path);
    }

    #[test]
    fn write_atomic_file_rejects_preexisting_tmp_collision_and_handles_concurrent_writers() {
        let pid = std::process::id();
        let test_dir = env::temp_dir().join(format!("photonic-h5-atomic-concurrency-{pid}"));
        let _ = fs::remove_dir_all(&test_dir);
        fs::create_dir_all(&test_dir).expect("criar diretório temporário de teste");

        // 1. Pré-existência de `{target}.tmp.{pid}` não pode ser sobrescrita nem removida
        //    por `write_atomic_file`, garantindo sufixo único (pid + contador atômico).
        let legacy_target = test_dir.join("legacy-target.json");
        let legacy_target_str = legacy_target.to_string_lossy().into_owned();
        let legacy_tmp = format!("{legacy_target_str}.tmp.{pid}");
        fs::write(&legacy_tmp, b"sentinel-preexisting-tmp")
            .expect("criar sentinela pré-existente .tmp.<pid>");

        write_atomic_file(&legacy_target_str, b"{\"status\":\"PASS\"}\n")
            .expect("write_atomic_file deve concluir sem colidir com .tmp.<pid> pré-existente");
        assert_eq!(
            fs::read_to_string(&legacy_tmp).expect("sentinela .tmp.<pid> deve permanecer intacta"),
            "sentinel-preexisting-tmp",
            "write_atomic_file não deve sobrescrever nem remover arquivo temporário pré-existente"
        );
        let _ = fs::remove_file(&legacy_tmp);

        // 2. Escritores concorrentes no mesmo processo gravando `--verdict-json` em arquivo
        //    compartilhado e em arquivos distintos não podem colidir nem deixar `.tmp.*` órfãos.
        let (bundle, pubkey) = build_valid_bundle("IETF-204", [77u8; 32]);
        let bundle_raw = bundle.to_string();
        let shared_verdict_path = test_dir.join("shared-verdict.json");
        let shared_verdict_str = shared_verdict_path.to_string_lossy().into_owned();

        let thread_count = 8usize;
        let iterations = 12usize;
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(thread_count);
            for tid in 0..thread_count {
                let bundle_ref = bundle_raw.as_str();
                let pubkey_ref = pubkey.as_str();
                let shared_ref = shared_verdict_str.as_str();
                let distinct_path = test_dir
                    .join(format!("distinct-verdict-{tid}.json"))
                    .to_string_lossy()
                    .into_owned();
                handles.push(scope.spawn(move || {
                    for _ in 0..iterations {
                        let shared_args: Vec<String> = vec![
                            "--bundle".into(),
                            "-".into(),
                            "--trusted-pubkey-hex".into(),
                            pubkey_ref.to_string(),
                            "--verdict-json".into(),
                            shared_ref.to_string(),
                        ];
                        let (verdict_shared, exit_shared) =
                            evaluate_cli(&shared_args, bundle_ref.as_bytes());
                        assert_eq!(
                            exit_shared,
                            ExitCode::SUCCESS,
                            "escrita concorrente compartilhada falhou na thread {tid}: {verdict_shared}"
                        );
                        assert_eq!(verdict_shared["status"], "PASS");

                        let distinct_args: Vec<String> = vec![
                            "--bundle".into(),
                            "-".into(),
                            "--trusted-pubkey-hex".into(),
                            pubkey_ref.to_string(),
                            "--verdict-json".into(),
                            distinct_path.clone(),
                        ];
                        let (verdict_distinct, exit_distinct) =
                            evaluate_cli(&distinct_args, bundle_ref.as_bytes());
                        assert_eq!(
                            exit_distinct,
                            ExitCode::SUCCESS,
                            "escrita concorrente distinta falhou na thread {tid}: {verdict_distinct}"
                        );
                        assert_eq!(verdict_distinct["status"], "PASS");
                    }
                }));
            }
            for handle in handles {
                handle
                    .join()
                    .expect("thread de escrita concorrente não deve entrar em pânico");
            }
        });

        let shared_persisted: Value = serde_json::from_str(
            &fs::read_to_string(&shared_verdict_path).expect("ler veredito compartilhado"),
        )
        .expect("veredito compartilhado deve conter JSON íntegro");
        assert_eq!(shared_persisted["status"], "PASS");

        for tid in 0..thread_count {
            let distinct_path = test_dir.join(format!("distinct-verdict-{tid}.json"));
            let distinct_persisted: Value = serde_json::from_str(
                &fs::read_to_string(&distinct_path).expect("ler veredito distinto"),
            )
            .expect("veredito distinto deve conter JSON íntegro");
            assert_eq!(distinct_persisted["status"], "PASS");
        }

        let leftover_tmps: Vec<String> = fs::read_dir(&test_dir)
            .expect("listar diretório temporário de teste")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp."))
            .collect();
        assert!(
            leftover_tmps.is_empty(),
            "nenhum arquivo temporário .tmp.* pode restar após escritas concorrentes: {leftover_tmps:?}"
        );

        // 3. Criação exclusiva (`create_new(true)`): se o caminho temporário exato já existir,
        //    deve falhar com `AlreadyExists` sem sobrescrever nem remover o arquivo existente.
        let collision_target = test_dir.join("collision-target.json");
        let collision_target_str = collision_target.to_string_lossy().into_owned();
        let collision_tmp = atomic_tmp_path(&collision_target_str, 999_999);
        fs::write(&collision_tmp, b"preexisting-exclusive-sentinel")
            .expect("criar arquivo temporário colidente");
        let collision_err =
            write_atomic_file_with_tmp_path(&collision_target_str, &collision_tmp, b"novo")
                .expect_err("create_new(true) deve rejeitar arquivo temporário já existente");
        assert_eq!(collision_err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(
            fs::read_to_string(&collision_tmp)
                .expect("arquivo pré-existente não pode ser removido em erro AlreadyExists"),
            "preexisting-exclusive-sentinel"
        );
        assert!(!collision_target.exists());

        let _ = fs::remove_dir_all(&test_dir);
    }
}
