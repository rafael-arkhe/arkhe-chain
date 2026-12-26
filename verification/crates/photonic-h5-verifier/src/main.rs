//! Verificador externo independente de pacotes `PhotonicH5BundleV1` (`arkhe-photonic-h5-bundle/v1`)
//! para os perfis `IETF-204`, `IETF-205` e `Optical-Lane-Activation`.
//!
//! Opera com TCB mínimo — sem qualquer dependência de `arkhe-kernel`, `arkhe-core` ou
//! `PhotonicFinalitySink` — utilizando exclusivamente `serde_json`, `blake3` e `ed25519-dalek`
//! para re-derivar de forma independente todos os digests AKG-CBOR-v1 + BLAKE3, validar a
//! telemetria gNMI `<= 100 ms`, o tripwire `PHOT-I12`, o bias drift TFLN, a reconciliação de I/O,
//! a cadeia Ring 6 + envelope V1 + âncora H5 e verificar a assinatura Ed25519 contra uma chave
//! pública confiável fixada externamente, em modo estritamente *fail-closed*.

#![deny(unsafe_code)]

use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::{self, Read};
use std::process::ExitCode;

const PHOTONIC_H5_BUNDLE_SCHEMA: &str = "arkhe-photonic-h5-bundle/v1";
const PHOTONIC_H5_VERDICT_SCHEMA: &str = "arkhe-photonic-h5-verification-verdict/v1";
const RING6_PHOTONIC_ESCALATION_PATH: &str = "L4 -> RING 6 (R1-R9)";
const V1_H5_RECONCILIATION_ROUTE: &str = "FS -> R6 -> H5 + L5 + V1";

const GNMI_MAX_CADENCE_MS: u64 = 100;
const GNMI_MAX_AGE_NS: u64 = 100_000_000;
const MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS: u64 = 5_000_000_000;
const PHOT_I12_SECONDS_PER_DAY: u128 = 86_400;

const ZERO_DIGEST_HEX: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const ZERO_SIGNATURE_HEX: &str = "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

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

const REJECTION_TRUSTED_PUBKEY_MISSING: &str = "TRUSTED_PUBKEY_MISSING";
const REJECTION_UNTRUSTED_SIGNER_PUBKEY: &str = "UNTRUSTED_SIGNER_PUBKEY";
const REJECTION_FRESHNESS_EXPIRED: &str = "FRESHNESS_EXPIRED";

const ALLOWED_IETF_PROFILES: &[&str] = &["IETF-204", "IETF-205", "Optical-Lane-Activation"];
const ALLOWED_ACT_TYPES: &[&str] = &[
    "ACTIVATE_OPTICAL_LINK",
    "RECONFIGURE_OPTICAL_ROUTE",
    "DEACTIVATE_OPTICAL_LINK",
];

const BUNDLE_KEYS: &[&str] = &[
    "schema",
    "profile",
    "descriptor",
    "finality_receipt",
    "gnmi_evidence",
    "io_fingerprint",
    "ring6_chain",
    "v1_envelope",
    "mmr_leaf_index",
    "mmr_root_hex",
    "h5_root_hex",
    "act_digest_hex",
    "receipt_digest_hex",
    "bundle_digest_hex",
    "public_key_hex",
    "signature_hex",
];

const DESCRIPTOR_KEYS: &[&str] = &[
    "act_id",
    "act_type",
    "package_id",
    "chiplet_id",
    "lane_id",
    "wavelength_nm",
    "route",
    "tenant",
    "data_class",
    "ietf_profile",
    "policy_epoch",
    "freshness_ns",
    "revocation_state",
    "power_bound_mw",
    "thermal_bound_c",
    "nonce",
];

const RECEIPT_KEYS: &[&str] = &[
    "act_id",
    "handle_id",
    "policy_epoch",
    "safety_plane_epoch",
    "route_commitment_hex",
    "wavelength_id",
    "switch_port",
    "route",
    "tenant",
    "issued_at_ns",
];

const GNMI_KEYS: &[&str] = &[
    "stream_id",
    "cadence_ms",
    "sampled_at_ns",
    "observed_at_now_ns",
    "pre_fec_ber_e12",
    "baseline_ber_e12",
    "observation_window_secs",
    "tfln_bias_drift_mv",
    "max_tfln_bias_drift_mv",
    "measured_power_mw",
    "measured_temp_c",
    "hardware_fingerprint_hex",
    "sample_digest_hex",
];

const IO_FP_KEYS: &[&str] = &[
    "tap_id",
    "route",
    "tenant",
    "wavelength_id",
    "switch_port",
    "egress_digest_hex",
    "receipt_digest_hex",
    "captured_at_ns",
    "fingerprint_digest_hex",
];

const RING6_KEYS: &[&str] = &[
    "escalation_path",
    "reconciliation_route",
    "verdict",
    "prefec_ber_status",
    "bias_drift_status",
    "policy_epoch",
    "safety_plane_epoch",
    "chain_digest_hex",
];

const V1_ENVELOPE_KEYS: &[&str] = &[
    "record_hash_hex",
    "kind",
    "subject_hex",
    "payload_digest_hex",
    "policy_digest_hex",
    "causal_parents_hex",
];

// ---------------------------------------------------------------------------
// Codificador determinístico AKG-CBOR-v1 (RFC 8949) sem dependências externas
// ---------------------------------------------------------------------------

fn write_cbor_head(major: u8, value: u64, out: &mut Vec<u8>) {
    let base = major << 5;
    if value <= 23 {
        out.push(base | (value as u8));
    } else if value <= u8::MAX as u64 {
        out.push(base | 24);
        out.push(value as u8);
    } else if value <= u16::MAX as u64 {
        out.push(base | 25);
        out.extend_from_slice(&(value as u16).to_be_bytes());
    } else if value <= u32::MAX as u64 {
        out.push(base | 26);
        out.extend_from_slice(&(value as u32).to_be_bytes());
    } else {
        out.push(base | 27);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

fn akg_cbor_encode_into(value: &Value, out: &mut Vec<u8>) -> Result<(), String> {
    match value {
        Value::Null => out.push(0xf6),
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::Number(num) => {
            if let Some(u) = num.as_u64() {
                write_cbor_head(0, u, out);
            } else if let Some(i) = num.as_i64() {
                let encoded = (-1i128 - i128::from(i)) as u64;
                write_cbor_head(1, encoded, out);
            } else {
                return Err(
                    "FAIL_CLOSED: números de ponto flutuante não são permitidos em AKG-CBOR-v1"
                        .to_string(),
                );
            }
        }
        Value::String(s) => {
            let bytes = s.as_bytes();
            write_cbor_head(3, bytes.len() as u64, out);
            out.extend_from_slice(bytes);
        }
        Value::Array(items) => {
            write_cbor_head(4, items.len() as u64, out);
            for item in items {
                akg_cbor_encode_into(item, out)?;
            }
        }
        Value::Object(map) => {
            let mut pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(map.len());
            for (k, v) in map {
                let mut k_buf = Vec::new();
                write_cbor_head(3, k.len() as u64, &mut k_buf);
                k_buf.extend_from_slice(k.as_bytes());

                let mut v_buf = Vec::new();
                akg_cbor_encode_into(v, &mut v_buf)?;
                pairs.push((k_buf, v_buf));
            }
            pairs.sort_by(|a, b| a.0.cmp(&b.0));
            write_cbor_head(5, pairs.len() as u64, out);
            for (k_buf, v_buf) in pairs {
                out.extend_from_slice(&k_buf);
                out.extend_from_slice(&v_buf);
            }
        }
    }
    Ok(())
}

fn akg_cbor_encode(value: &Value) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    akg_cbor_encode_into(value, &mut out)?;
    Ok(out)
}

fn blake3_domain_hex(domain: &[u8], payload: &[u8]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(payload);
    encode_hex_lower(hasher.finalize().as_bytes())
}

fn blake3_domain_cbor_hex(domain: &[u8], payload: &Value) -> Result<String, String> {
    let encoded = akg_cbor_encode(payload)?;
    Ok(blake3_domain_hex(domain, &encoded))
}

// ---------------------------------------------------------------------------
// Utilitários hexadecimais, comparação em tempo constante e scanner JSON estrito
// ---------------------------------------------------------------------------

fn encode_hex_lower(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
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

fn decode_lower_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(format!(
            "caractere hexadecimal minúsculo inválido: 0x{b:02x}"
        )),
    }
}

fn is_lower_hex_len(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_nonzero_hex64(s: &str) -> bool {
    is_lower_hex_len(s, 64) && s != ZERO_DIGEST_HEX
}

fn is_nonzero_hex128(s: &str) -> bool {
    is_lower_hex_len(s, 128) && s != ZERO_SIGNATURE_HEX
}

fn is_nonempty_str(s: &str) -> bool {
    !s.trim().is_empty()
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

/// Verifica lexicamente se algum objeto JSON no texto bruto possui chaves duplicadas.
///
/// `serde_json::from_str::<Value>` sobrescreve chaves duplicadas silenciosamente; esta etapa
/// garante rejeição *fail-closed* antes de qualquer validação estrutural.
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
                    Some(&b',') => {
                        *pos += 1;
                    }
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
                    Some(&b',') => {
                        *pos += 1;
                    }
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

fn add_rejection(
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
// Re-derivação independente dos digests canônicos AKG-CBOR-v1 + BLAKE3
// ---------------------------------------------------------------------------

fn compute_act_digest_hex(descriptor: &Value) -> Result<String, String> {
    blake3_domain_cbor_hex(DOMAIN_CANDIDATE_ACT, descriptor)
}

#[allow(clippy::too_many_arguments)]
fn compute_route_commitment_hex(
    act_digest_hex: &str,
    wavelength_nm: u64,
    route: &str,
    tenant: &str,
    data_class: &str,
    policy_epoch: u64,
    wavelength_id: &str,
    switch_port: &str,
) -> Result<String, String> {
    let payload = serde_json::json!({
        "act_digest": act_digest_hex,
        "wavelength_id": wavelength_id,
        "switch_port": switch_port,
        "wavelength_nm": wavelength_nm,
        "route": route,
        "tenant": tenant,
        "data_class": data_class,
        "policy_epoch": policy_epoch,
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

fn bundle_unsigned_cbor_bytes(bundle: &Map<String, Value>) -> Result<Vec<u8>, String> {
    let unsigned = serde_json::json!({
        "schema": bundle["schema"],
        "profile": bundle["profile"],
        "descriptor": bundle["descriptor"],
        "finality_receipt": bundle["finality_receipt"],
        "gnmi_evidence": bundle["gnmi_evidence"],
        "io_fingerprint": bundle["io_fingerprint"],
        "ring6_chain": bundle["ring6_chain"],
        "v1_envelope": bundle["v1_envelope"],
        "mmr_leaf_index": bundle["mmr_leaf_index"],
        "mmr_root_hex": bundle["mmr_root_hex"],
        "h5_root_hex": bundle["h5_root_hex"],
        "act_digest_hex": bundle["act_digest_hex"],
        "receipt_digest_hex": bundle["receipt_digest_hex"],
        "public_key_hex": bundle["public_key_hex"],
    });
    akg_cbor_encode(&unsigned)
}

// ---------------------------------------------------------------------------
// Verificador principal fail-closed do contrato canônico PhotonicH5BundleV1
// ---------------------------------------------------------------------------

/// Verifica de forma independente e *fail-closed* um pacote JSON bruto `PhotonicH5BundleV1`
/// (`arkhe-photonic-h5-bundle/v1`) contra a chave pública Ed25519 confiável fornecida
/// externamente em hexadecimal minúsculo (64 caracteres).
pub fn verify_bundle_json_text(raw_json: &str, trusted_pubkey_hex: &str) -> Value {
    let mut checks_passed = Vec::new();
    let mut errors = Vec::new();
    let mut rejection_codes = Vec::new();

    // 0. Validar âncora externa confiável ANTES de confiar em qualquer campo do JSON.
    let normalized_trusted = trusted_pubkey_hex.trim().to_ascii_lowercase();
    if normalized_trusted.is_empty() {
        add_rejection(
            &mut rejection_codes,
            &mut errors,
            REJECTION_TRUSTED_PUBKEY_MISSING,
            "âncora externa confiável (--trusted-pubkey-hex / --trusted-pubkey-file) ausente",
        );
        return fail_verdict(errors, checks_passed, None, None, rejection_codes);
    }
    if !is_nonzero_hex64(&normalized_trusted) {
        add_rejection(
            &mut rejection_codes,
            &mut errors,
            REJECTION_TRUSTED_PUBKEY_MISSING,
            "âncora externa confiável inválida ou nula (esperados 32 bytes hex não nulos)",
        );
        return fail_verdict(errors, checks_passed, None, None, rejection_codes);
    }
    let trusted_pubkey_bytes = match decode_lower_hex_exact::<32>(&normalized_trusted) {
        Ok(b) => b,
        Err(err) => {
            add_rejection(
                &mut rejection_codes,
                &mut errors,
                REJECTION_TRUSTED_PUBKEY_MISSING,
                &format!("chave pública confiável inválida: {err}"),
            );
            return fail_verdict(errors, checks_passed, None, None, rejection_codes);
        }
    };
    let verifying_key = match VerifyingKey::from_bytes(&trusted_pubkey_bytes) {
        Ok(vk) => {
            checks_passed.push("external_ed25519_pubkey".to_string());
            vk
        }
        Err(err) => {
            add_rejection(
                &mut rejection_codes,
                &mut errors,
                REJECTION_TRUSTED_PUBKEY_MISSING,
                &format!("chave pública Ed25519 confiável rejeitada: {err}"),
            );
            return fail_verdict(errors, checks_passed, None, None, rejection_codes);
        }
    };

    // 1. Rejeitar chaves JSON duplicadas e fazer o parse estrito.
    if let Err(err) = check_no_duplicate_json_keys(raw_json) {
        errors.push(format!(
            "FAIL_CLOSED: JSON inválido ou com chaves duplicadas na entrada do pacote H5: {err}"
        ));
        return fail_verdict(errors, checks_passed, None, None, rejection_codes);
    }
    let root_value: Value = match serde_json::from_str(raw_json) {
        Ok(v) => v,
        Err(err) => {
            errors.push(format!(
                "FAIL_CLOSED: falha ao analisar JSON do pacote H5: {err}"
            ));
            return fail_verdict(errors, checks_passed, None, None, rejection_codes);
        }
    };
    let Some(bundle) = root_value.as_object() else {
        errors.push("FAIL_CLOSED: raiz do pacote H5 deve ser um objeto JSON".to_string());
        return fail_verdict(errors, checks_passed, None, None, rejection_codes);
    };

    let bundle_schema = bundle.get("schema").and_then(Value::as_str);
    let bundle_digest_hint = bundle.get("bundle_digest_hex").and_then(Value::as_str);

    if !check_exact_keys("bundle", bundle, BUNDLE_KEYS, &mut errors) {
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
            "FAIL_CLOSED: schema inválido '{}' (esperado '{PHOTONIC_H5_BUNDLE_SCHEMA}')",
            bundle_schema.unwrap_or("<ausente>")
        ));
    } else {
        checks_passed.push("schema_photonic_h5_v1".to_string());
    }

    let bundle_profile = get_str(bundle, "profile", "bundle", &mut errors);
    if !ALLOWED_IETF_PROFILES.contains(&bundle_profile) {
        errors.push(format!(
            "FAIL_CLOSED: perfil IETF inválido '{bundle_profile}'"
        ));
    } else {
        checks_passed.push("ietf_profile".to_string());
    }

    let Some(descriptor_val) = bundle.get("descriptor") else {
        errors.push("FAIL_CLOSED: 'descriptor' ausente".to_string());
        return fail_verdict(
            errors,
            checks_passed,
            bundle_schema,
            bundle_digest_hint,
            rejection_codes,
        );
    };
    let (Some(descriptor), Some(receipt), Some(gnmi), Some(io_fp), Some(ring6), Some(v1)) = (
        descriptor_val.as_object(),
        bundle.get("finality_receipt").and_then(Value::as_object),
        bundle.get("gnmi_evidence").and_then(Value::as_object),
        bundle.get("io_fingerprint").and_then(Value::as_object),
        bundle.get("ring6_chain").and_then(Value::as_object),
        bundle.get("v1_envelope").and_then(Value::as_object),
    ) else {
        errors.push(
            "FAIL_CLOSED: seções estruturais do pacote H5 devem ser objetos JSON".to_string(),
        );
        return fail_verdict(
            errors,
            checks_passed,
            bundle_schema,
            bundle_digest_hint,
            rejection_codes,
        );
    };

    let ok_sub = check_exact_keys("descriptor", descriptor, DESCRIPTOR_KEYS, &mut errors)
        & check_exact_keys("finality_receipt", receipt, RECEIPT_KEYS, &mut errors)
        & check_exact_keys("gnmi_evidence", gnmi, GNMI_KEYS, &mut errors)
        & check_exact_keys("io_fingerprint", io_fp, IO_FP_KEYS, &mut errors)
        & check_exact_keys("ring6_chain", ring6, RING6_KEYS, &mut errors)
        & check_exact_keys("v1_envelope", v1, V1_ENVELOPE_KEYS, &mut errors);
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
        let s = get_str(descriptor, field, "descriptor", &mut errors);
        if !is_nonempty_str(s) {
            errors.push(format!("FAIL_CLOSED: descriptor.{field} inválido ou vazio"));
        }
    }
    let desc_act_id = get_str(descriptor, "act_id", "descriptor", &mut errors);
    let desc_act_type = get_str(descriptor, "act_type", "descriptor", &mut errors);
    let desc_route = get_str(descriptor, "route", "descriptor", &mut errors);
    let desc_tenant = get_str(descriptor, "tenant", "descriptor", &mut errors);
    let desc_data_class = get_str(descriptor, "data_class", "descriptor", &mut errors);
    let desc_profile = get_str(descriptor, "ietf_profile", "descriptor", &mut errors);
    let desc_revocation = get_str(descriptor, "revocation_state", "descriptor", &mut errors);

    if !ALLOWED_ACT_TYPES.contains(&desc_act_type) {
        errors.push(format!(
            "FAIL_CLOSED: descriptor.act_type inválido '{desc_act_type}'"
        ));
    }
    if !ALLOWED_IETF_PROFILES.contains(&desc_profile) {
        errors.push(format!(
            "FAIL_CLOSED: descriptor.ietf_profile inválido '{desc_profile}'"
        ));
    } else if desc_profile != bundle_profile {
        errors.push(format!(
            "FAIL_CLOSED: bundle.profile '{bundle_profile}' diverge de descriptor.ietf_profile '{desc_profile}'"
        ));
    }
    if desc_revocation != "ACTIVE" {
        errors.push(format!(
            "FAIL_CLOSED: descriptor.revocation_state deve ser 'ACTIVE' (recebido '{desc_revocation}')"
        ));
    }

    let desc_wavelength_nm = get_u64(descriptor, "wavelength_nm", "descriptor", &mut errors);
    let desc_policy_epoch = get_u64(descriptor, "policy_epoch", "descriptor", &mut errors);
    let desc_freshness_ns = get_u64(descriptor, "freshness_ns", "descriptor", &mut errors);
    let desc_power_bound_mw = get_u64(descriptor, "power_bound_mw", "descriptor", &mut errors);
    let desc_thermal_bound_c = get_i64(descriptor, "thermal_bound_c", "descriptor", &mut errors);

    if desc_wavelength_nm.is_none_or(|v| v == 0) {
        errors.push("FAIL_CLOSED: descriptor.wavelength_nm deve ser inteiro positivo".to_string());
    }
    if desc_policy_epoch.is_none_or(|v| v == 0) {
        errors.push("FAIL_CLOSED: descriptor.policy_epoch deve ser inteiro positivo".to_string());
    }
    if desc_freshness_ns.is_none_or(|v| v == 0) {
        errors.push("FAIL_CLOSED: descriptor.freshness_ns deve ser inteiro positivo".to_string());
    }
    if desc_power_bound_mw.is_none_or(|v| v == 0) {
        errors.push("FAIL_CLOSED: descriptor.power_bound_mw deve ser inteiro positivo".to_string());
    }
    if desc_thermal_bound_c.is_none_or(|v| v <= 0) {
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

    let desc_wavelength_nm = desc_wavelength_nm.expect("validado acima");
    let desc_policy_epoch = desc_policy_epoch.expect("validado acima");
    let desc_freshness_ns = desc_freshness_ns.expect("validado acima");
    let desc_power_bound_mw = desc_power_bound_mw.expect("validado acima");
    let desc_thermal_bound_c = desc_thermal_bound_c.expect("validado acima");

    let expected_act_digest = match compute_act_digest_hex(descriptor_val) {
        Ok(d) => d,
        Err(err) => {
            errors.push(err);
            return fail_verdict(
                errors,
                checks_passed,
                bundle_schema,
                bundle_digest_hint,
                rejection_codes,
            );
        }
    };
    let claimed_act_digest = get_str(bundle, "act_digest_hex", "bundle", &mut errors);
    if !is_nonzero_hex64(claimed_act_digest)
        || !constant_time_str_eq(claimed_act_digest, &expected_act_digest)
    {
        errors.push("FAIL_CLOSED: act_digest_hex diverge da re-derivação canônica BLAKE3".into());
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
        let s = get_str(receipt, field, "finality_receipt", &mut errors);
        if !is_nonempty_str(s) {
            errors.push(format!("FAIL_CLOSED: finality_receipt.{field} inválido"));
        }
    }
    let rcpt_act_id = get_str(receipt, "act_id", "finality_receipt", &mut errors);
    let rcpt_wavelength_id = get_str(receipt, "wavelength_id", "finality_receipt", &mut errors);
    let rcpt_switch_port = get_str(receipt, "switch_port", "finality_receipt", &mut errors);
    let rcpt_route = get_str(receipt, "route", "finality_receipt", &mut errors);
    let rcpt_tenant = get_str(receipt, "tenant", "finality_receipt", &mut errors);
    let rcpt_route_commitment = get_str(
        receipt,
        "route_commitment_hex",
        "finality_receipt",
        &mut errors,
    );
    let rcpt_policy_epoch = get_u64(receipt, "policy_epoch", "finality_receipt", &mut errors);
    let rcpt_safety_epoch = get_u64(
        receipt,
        "safety_plane_epoch",
        "finality_receipt",
        &mut errors,
    );
    let rcpt_issued_at_ns = get_u64(receipt, "issued_at_ns", "finality_receipt", &mut errors);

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
    if rcpt_issued_at_ns.is_none_or(|v| v == 0) {
        errors.push(
            "FAIL_CLOSED: finality_receipt.issued_at_ns deve ser inteiro positivo".to_string(),
        );
    }
    if rcpt_act_id != desc_act_id
        || rcpt_policy_epoch != Some(desc_policy_epoch)
        || rcpt_route != desc_route
        || rcpt_tenant != desc_tenant
    {
        errors.push("FAIL_CLOSED: finality_receipt diverge dos vínculos do descriptor".to_string());
    }

    let expected_route_commitment = match compute_route_commitment_hex(
        &expected_act_digest,
        desc_wavelength_nm,
        desc_route,
        desc_tenant,
        desc_data_class,
        desc_policy_epoch,
        rcpt_wavelength_id,
        rcpt_switch_port,
    ) {
        Ok(d) => d,
        Err(err) => {
            errors.push(err);
            return fail_verdict(
                errors,
                checks_passed,
                bundle_schema,
                bundle_digest_hint,
                rejection_codes,
            );
        }
    };
    if !is_nonzero_hex64(rcpt_route_commitment)
        || !constant_time_str_eq(rcpt_route_commitment, &expected_route_commitment)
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
            errors.push(err);
            return fail_verdict(
                errors,
                checks_passed,
                bundle_schema,
                bundle_digest_hint,
                rejection_codes,
            );
        }
    };
    let claimed_receipt_digest = get_str(bundle, "receipt_digest_hex", "bundle", &mut errors);
    if !is_nonzero_hex64(claimed_receipt_digest)
        || !constant_time_str_eq(claimed_receipt_digest, &expected_receipt_digest)
    {
        errors.push(
            "FAIL_CLOSED: receipt_digest_hex diverge da re-derivação canônica BLAKE3".to_string(),
        );
    } else {
        checks_passed.push("finality_receipt_rederived".to_string());
    }

    // 4. Validar telemetria gNMI (cadência <= 100 ms, frescor <= 100 ms, PHOT-I12, TFLN bias drift).
    let gnmi_stream_id = get_str(gnmi, "stream_id", "gnmi_evidence", &mut errors);
    if !is_nonempty_str(gnmi_stream_id) {
        errors.push("FAIL_CLOSED: gnmi_evidence.stream_id ausente".to_string());
    }
    let gnmi_cadence_ms = get_u64(gnmi, "cadence_ms", "gnmi_evidence", &mut errors);
    let gnmi_sampled_at_ns = get_u64(gnmi, "sampled_at_ns", "gnmi_evidence", &mut errors);
    let gnmi_observed_now_ns = get_u64(gnmi, "observed_at_now_ns", "gnmi_evidence", &mut errors);
    let gnmi_pre_fec_ber = get_u64(gnmi, "pre_fec_ber_e12", "gnmi_evidence", &mut errors);
    let gnmi_baseline_ber = get_u64(gnmi, "baseline_ber_e12", "gnmi_evidence", &mut errors);
    let gnmi_window_secs = get_u64(
        gnmi,
        "observation_window_secs",
        "gnmi_evidence",
        &mut errors,
    );
    let gnmi_bias_drift = get_i64(gnmi, "tfln_bias_drift_mv", "gnmi_evidence", &mut errors);
    let gnmi_max_bias_drift = get_u64(gnmi, "max_tfln_bias_drift_mv", "gnmi_evidence", &mut errors);
    let gnmi_power_mw = get_u64(gnmi, "measured_power_mw", "gnmi_evidence", &mut errors);
    let gnmi_temp_c = get_i64(gnmi, "measured_temp_c", "gnmi_evidence", &mut errors);
    let gnmi_hw_fp = get_str(
        gnmi,
        "hardware_fingerprint_hex",
        "gnmi_evidence",
        &mut errors,
    );
    let gnmi_sample_digest = get_str(gnmi, "sample_digest_hex", "gnmi_evidence", &mut errors);

    let mut gnmi_policy_ok = true;
    if gnmi_cadence_ms.is_none_or(|c| c == 0 || c > GNMI_MAX_CADENCE_MS) {
        errors.push("FAIL_CLOSED: gnmi_evidence.cadence_ms fora do limite 1..=100 ms".to_string());
        gnmi_policy_ok = false;
    }
    match (gnmi_sampled_at_ns, gnmi_observed_now_ns) {
        (Some(sampled), Some(now))
            if sampled > 0 && now >= sampled && (now - sampled) <= GNMI_MAX_AGE_NS =>
        {
            if desc_freshness_ns > now {
                add_rejection(
                    &mut rejection_codes,
                    &mut errors,
                    REJECTION_FRESHNESS_EXPIRED,
                    "descriptor.freshness_ns excede gnmi_evidence.observed_at_now_ns (descritor expirado/futuro)",
                );
                gnmi_policy_ok = false;
            } else if (now - desc_freshness_ns) > MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS {
                add_rejection(
                    &mut rejection_codes,
                    &mut errors,
                    REJECTION_FRESHNESS_EXPIRED,
                    &format!(
                        "descriptor.freshness_ns excede o teto máximo de idade ({MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS} ns)"
                    ),
                );
                gnmi_policy_ok = false;
            } else {
                checks_passed.push("descriptor_freshness_valid".to_string());
            }
        }
        _ => {
            errors.push("FAIL_CLOSED: telemetria gNMI ausente ou stale (>100 ms)".to_string());
            gnmi_policy_ok = false;
        }
    }

    match (gnmi_pre_fec_ber, gnmi_baseline_ber, gnmi_window_secs) {
        (Some(pre_fec), Some(baseline), Some(window)) if baseline > 0 && window > 0 => {
            let delta = u128::from(pre_fec.saturating_sub(baseline));
            if delta * PHOT_I12_SECONDS_PER_DAY >= 9u128 * u128::from(baseline) * u128::from(window)
            {
                errors.push(
                    "FAIL_CLOSED: tripwire PHOT-I12 violado (pre-FEC BER trending >= 1 década/dia)"
                        .to_string(),
                );
                gnmi_policy_ok = false;
            }
        }
        _ => {
            errors.push("FAIL_CLOSED: parâmetros pre-FEC BER inválidos em gnmi_evidence".into());
            gnmi_policy_ok = false;
        }
    }

    match (gnmi_bias_drift, gnmi_max_bias_drift) {
        (Some(drift), Some(max_drift)) if drift.unsigned_abs() <= max_drift => {}
        _ => {
            errors.push("FAIL_CLOSED: bias drift TFLN fora do envelope permitido".to_string());
            gnmi_policy_ok = false;
        }
    }

    match (gnmi_power_mw, gnmi_temp_c) {
        (Some(p), Some(t)) if p <= desc_power_bound_mw && t <= desc_thermal_bound_c => {}
        _ => {
            errors.push(
                "FAIL_CLOSED: potência ou temperatura gNMI excede limites do descriptor".into(),
            );
            gnmi_policy_ok = false;
        }
    }

    if !is_nonzero_hex64(gnmi_hw_fp) {
        errors.push(
            "FAIL_CLOSED: gnmi_evidence.hardware_fingerprint_hex inválido ou nulo".to_string(),
        );
        gnmi_policy_ok = false;
    }

    let expected_sample_digest = match compute_gnmi_sample_digest_hex(gnmi) {
        Ok(d) => d,
        Err(err) => {
            errors.push(err);
            return fail_verdict(
                errors,
                checks_passed,
                bundle_schema,
                bundle_digest_hint,
                rejection_codes,
            );
        }
    };
    if !is_nonzero_hex64(gnmi_sample_digest)
        || !constant_time_str_eq(gnmi_sample_digest, &expected_sample_digest)
    {
        errors.push(
            "FAIL_CLOSED: gnmi_evidence.sample_digest_hex diverge da re-derivação BLAKE3"
                .to_string(),
        );
    } else if gnmi_policy_ok {
        checks_passed.push("gnmi_100ms_and_phot_i12".to_string());
    }

    // 5. Validar reconciliação do fingerprint de I/O (network tap) contra egresso e recibo.
    let io_tap_id = get_str(io_fp, "tap_id", "io_fingerprint", &mut errors);
    let io_route = get_str(io_fp, "route", "io_fingerprint", &mut errors);
    let io_tenant = get_str(io_fp, "tenant", "io_fingerprint", &mut errors);
    let io_wavelength_id = get_str(io_fp, "wavelength_id", "io_fingerprint", &mut errors);
    let io_switch_port = get_str(io_fp, "switch_port", "io_fingerprint", &mut errors);
    let io_egress_digest = get_str(io_fp, "egress_digest_hex", "io_fingerprint", &mut errors);
    let io_receipt_digest = get_str(io_fp, "receipt_digest_hex", "io_fingerprint", &mut errors);
    let io_captured_at_ns = get_u64(io_fp, "captured_at_ns", "io_fingerprint", &mut errors);
    let io_fp_digest = get_str(
        io_fp,
        "fingerprint_digest_hex",
        "io_fingerprint",
        &mut errors,
    );

    if !is_nonempty_str(io_tap_id) {
        errors.push("FAIL_CLOSED: io_fingerprint.tap_id ausente".to_string());
    }
    if io_captured_at_ns.is_none_or(|v| v == 0) {
        errors.push("FAIL_CLOSED: io_fingerprint.captured_at_ns inválido".to_string());
    }
    if io_route != desc_route
        || io_tenant != desc_tenant
        || io_wavelength_id != rcpt_wavelength_id
        || io_switch_port != rcpt_switch_port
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
            errors.push(err);
            return fail_verdict(
                errors,
                checks_passed,
                bundle_schema,
                bundle_digest_hint,
                rejection_codes,
            );
        }
    };
    if !is_nonzero_hex64(io_egress_digest)
        || !constant_time_str_eq(io_egress_digest, &expected_egress_digest)
    {
        errors.push(
            "FAIL_CLOSED: io_fingerprint.egress_digest_hex diverge do egresso autorizado"
                .to_string(),
        );
    }
    if !is_nonzero_hex64(io_receipt_digest)
        || !constant_time_str_eq(io_receipt_digest, &expected_receipt_digest)
    {
        errors.push(
            "FAIL_CLOSED: io_fingerprint.receipt_digest_hex diverge de receipt_digest_hex"
                .to_string(),
        );
    }
    let expected_fp_digest = match compute_io_fingerprint_digest_hex(io_fp) {
        Ok(d) => d,
        Err(err) => {
            errors.push(err);
            return fail_verdict(
                errors,
                checks_passed,
                bundle_schema,
                bundle_digest_hint,
                rejection_codes,
            );
        }
    };
    if !is_nonzero_hex64(io_fp_digest) || !constant_time_str_eq(io_fp_digest, &expected_fp_digest) {
        errors.push(
            "FAIL_CLOSED: io_fingerprint.fingerprint_digest_hex diverge da re-derivação"
                .to_string(),
        );
    } else {
        checks_passed.push("io_fingerprint_reconciled".to_string());
    }

    // 6. Validar cadeia Ring 6 + V1 (EvidenceEnvelope) + âncora H5.
    let r6_escalation = get_str(ring6, "escalation_path", "ring6_chain", &mut errors);
    let r6_route = get_str(ring6, "reconciliation_route", "ring6_chain", &mut errors);
    let r6_verdict = get_str(ring6, "verdict", "ring6_chain", &mut errors);
    let r6_ber_status = get_str(ring6, "prefec_ber_status", "ring6_chain", &mut errors);
    let r6_bias_status = get_str(ring6, "bias_drift_status", "ring6_chain", &mut errors);
    let r6_policy_epoch = get_u64(ring6, "policy_epoch", "ring6_chain", &mut errors);
    let r6_safety_epoch = get_u64(ring6, "safety_plane_epoch", "ring6_chain", &mut errors);
    let r6_chain_digest = get_str(ring6, "chain_digest_hex", "ring6_chain", &mut errors);

    if r6_escalation != RING6_PHOTONIC_ESCALATION_PATH
        || r6_route != V1_H5_RECONCILIATION_ROUTE
        || r6_verdict != "admitted"
        || r6_ber_status != "NOMINAL"
        || r6_bias_status != "NOMINAL"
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
            errors.push(err);
            return fail_verdict(
                errors,
                checks_passed,
                bundle_schema,
                bundle_digest_hint,
                rejection_codes,
            );
        }
    };
    if !is_nonzero_hex64(r6_chain_digest)
        || !constant_time_str_eq(r6_chain_digest, &expected_ring6_digest)
    {
        errors
            .push("FAIL_CLOSED: ring6_chain.chain_digest_hex diverge da re-derivação".to_string());
    } else {
        checks_passed.push("ring6_chain".to_string());
    }

    let v1_kind = get_str(v1, "kind", "v1_envelope", &mut errors);
    let v1_subject = get_str(v1, "subject_hex", "v1_envelope", &mut errors);
    let v1_payload = get_str(v1, "payload_digest_hex", "v1_envelope", &mut errors);
    let v1_policy = get_str(v1, "policy_digest_hex", "v1_envelope", &mut errors);
    let v1_record = get_str(v1, "record_hash_hex", "v1_envelope", &mut errors);
    let v1_parents: Option<Vec<&str>> = v1
        .get("causal_parents_hex")
        .and_then(Value::as_array)
        .and_then(|arr| arr.iter().map(Value::as_str).collect());

    if v1_kind != "photonic.finality.v1_h5" {
        errors.push(format!(
            "FAIL_CLOSED: v1_envelope.kind inválido '{v1_kind}'"
        ));
    }

    let rcpt_policy_epoch_val = rcpt_policy_epoch.unwrap_or(0);
    let rcpt_safety_epoch_val = rcpt_safety_epoch.unwrap_or(0);
    let (expected_payload_digest, expected_policy_digest, expected_record_hash, expected_parents) =
        match compute_v1_envelope_hashes(
            v1_kind,
            &expected_act_digest,
            rcpt_policy_epoch_val,
            rcpt_safety_epoch_val,
            rcpt_wavelength_id,
            rcpt_switch_port,
            &expected_sample_digest,
            &expected_fp_digest,
            &expected_receipt_digest,
        ) {
            Ok(tuple) => tuple,
            Err(err) => {
                errors.push(err);
                return fail_verdict(
                    errors,
                    checks_passed,
                    bundle_schema,
                    bundle_digest_hint,
                    rejection_codes,
                );
            }
        };

    let parents_match = v1_parents.as_ref().is_some_and(|p| {
        p.len() == expected_parents.len()
            && p.iter()
                .zip(expected_parents.iter())
                .all(|(a, b)| constant_time_str_eq(a, b))
    });

    if !is_nonzero_hex64(v1_subject)
        || !constant_time_str_eq(v1_subject, &expected_act_digest)
        || !is_nonzero_hex64(v1_payload)
        || !constant_time_str_eq(v1_payload, &expected_payload_digest)
        || !is_nonzero_hex64(v1_policy)
        || !constant_time_str_eq(v1_policy, &expected_policy_digest)
        || !is_nonzero_hex64(v1_record)
        || !constant_time_str_eq(v1_record, &expected_record_hash)
        || !parents_match
    {
        errors.push("FAIL_CLOSED: v1_envelope diverge da cadeia causal V1/H5 esperada".to_string());
    } else {
        checks_passed.push("v1_envelope_chain".to_string());
    }

    let mmr_leaf_index = get_u64(bundle, "mmr_leaf_index", "bundle", &mut errors);
    let mmr_root_hex = get_str(bundle, "mmr_root_hex", "bundle", &mut errors);
    let claimed_h5_root = get_str(bundle, "h5_root_hex", "bundle", &mut errors);

    if !is_nonzero_hex64(mmr_root_hex) {
        errors.push("FAIL_CLOSED: mmr_root_hex inválido ou nulo".to_string());
    } else if let Some(leaf_idx) = mmr_leaf_index {
        let expected_h5_root = match compute_h5_root_hex(
            &expected_record_hash,
            leaf_idx,
            mmr_root_hex,
            rcpt_policy_epoch_val,
            rcpt_safety_epoch_val,
        ) {
            Ok(d) => d,
            Err(err) => {
                errors.push(err);
                return fail_verdict(
                    errors,
                    checks_passed,
                    bundle_schema,
                    bundle_digest_hint,
                    rejection_codes,
                );
            }
        };
        if !is_nonzero_hex64(claimed_h5_root)
            || !constant_time_str_eq(claimed_h5_root, &expected_h5_root)
        {
            errors.push("FAIL_CLOSED: h5_root_hex diverge da âncora canônica H5".to_string());
        } else {
            checks_passed.push("h5_anchor_root".to_string());
        }
    }

    // 7. Validar vínculo com âncora externa confiável, re-derivar bundle_digest_hex e verificar Ed25519.
    let bundle_pubkey_raw = get_str(bundle, "public_key_hex", "bundle", &mut errors);
    let bundle_pubkey_lower = bundle_pubkey_raw.to_ascii_lowercase();
    if !is_nonzero_hex64(&bundle_pubkey_lower) {
        add_rejection(
            &mut rejection_codes,
            &mut errors,
            REJECTION_UNTRUSTED_SIGNER_PUBKEY,
            "public_key_hex do pacote H5 inválido ou nulo",
        );
    } else if !constant_time_str_eq(&normalized_trusted, &bundle_pubkey_lower) {
        add_rejection(
            &mut rejection_codes,
            &mut errors,
            REJECTION_UNTRUSTED_SIGNER_PUBKEY,
            "public_key_hex do pacote H5 diverge da chave pública confiável fixada",
        );
    } else {
        checks_passed.push("public_key_trust_anchor".to_string());
    }

    let sig_hex = get_str(bundle, "signature_hex", "bundle", &mut errors);
    if !is_nonzero_hex128(sig_hex) {
        errors.push(
            "FAIL_CLOSED: signature_hex deve ter 128 hex minúsculos não nulos (64 bytes Ed25519)"
                .to_string(),
        );
    }

    if errors.is_empty() {
        let unsigned_bytes = match bundle_unsigned_cbor_bytes(bundle) {
            Ok(b) => b,
            Err(err) => {
                errors.push(err);
                return fail_verdict(
                    errors,
                    checks_passed,
                    bundle_schema,
                    bundle_digest_hint,
                    rejection_codes,
                );
            }
        };
        let expected_bundle_digest = blake3_domain_hex(DOMAIN_H5_BUNDLE, &unsigned_bytes);
        let claimed_bundle_digest = get_str(bundle, "bundle_digest_hex", "bundle", &mut errors);
        if !is_nonzero_hex64(claimed_bundle_digest)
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
                errors.push(format!("FAIL_CLOSED: signature_hex inválida: {err}"));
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
        "bundle_schema": bundle_schema.unwrap_or(PHOTONIC_H5_BUNDLE_SCHEMA),
        "bundle_digest_hex": bundle_digest_hint.unwrap_or_default(),
        "act_digest_hex": expected_act_digest,
        "route_commitment_hex": expected_route_commitment,
        "h5_root_hex": claimed_h5_root,
        "checks_passed": checks_passed,
        "errors": [],
        "rejection_codes": [],
    })
}

fn print_usage() {
    eprintln!(
        "Uso: photonic-h5-verifier [--bundle <arquivo|->] (<arquivo|->) \
         (--trusted-pubkey-hex <64-hex> | --trusted-pubkey-file <arquivo>)"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        return ExitCode::from(2);
    }

    let mut bundle_source: Option<String> = None;
    let mut pubkey_hex: Option<String> = None;
    let mut pubkey_file: Option<String> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            "--bundle" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("FAIL_CLOSED: --bundle requer um caminho ou '-'");
                    return ExitCode::from(2);
                }
                bundle_source = Some(args[i].clone());
            }
            "--trusted-pubkey-hex" | "--pubkey-hex" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("FAIL_CLOSED: {} requer 64 caracteres hex", args[i - 1]);
                    return ExitCode::from(2);
                }
                pubkey_hex = Some(args[i].clone());
            }
            "--trusted-pubkey-file" | "--pubkey-file" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("FAIL_CLOSED: {} requer caminho de arquivo", args[i - 1]);
                    return ExitCode::from(2);
                }
                pubkey_file = Some(args[i].clone());
            }
            other if !other.starts_with('-') || other == "-" => {
                if bundle_source.is_some() {
                    eprintln!("FAIL_CLOSED: argumento posicional inesperado '{other}'");
                    return ExitCode::from(2);
                }
                bundle_source = Some(other.to_string());
            }
            unknown => {
                eprintln!("FAIL_CLOSED: argumento desconhecido '{unknown}'");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let Some(source) = bundle_source else {
        eprintln!("FAIL_CLOSED: caminho do pacote H5 (ou '-') é obrigatório");
        print_usage();
        return ExitCode::from(2);
    };

    let resolved_pubkey = match (pubkey_hex, pubkey_file) {
        (Some(_), Some(_)) => {
            let verdict = fail_verdict(
                vec![
                    "FAIL_CLOSED: informe apenas --trusted-pubkey-hex ou --trusted-pubkey-file"
                        .to_string(),
                ],
                Vec::new(),
                None,
                None,
                vec![REJECTION_TRUSTED_PUBKEY_MISSING.to_string()],
            );
            println!(
                "{}",
                serde_json::to_string_pretty(&verdict)
                    .expect("serialização de veredito não pode falhar")
            );
            return ExitCode::from(2);
        }
        (Some(h), None) => h,
        (None, Some(path)) => match fs::read_to_string(&path) {
            Ok(content) => content,
            Err(err) => {
                let verdict = fail_verdict(
                    vec![format!(
                        "FAIL_CLOSED: falha ao ler chave pública confiável '{path}': {err}"
                    )],
                    Vec::new(),
                    None,
                    None,
                    vec![REJECTION_TRUSTED_PUBKEY_MISSING.to_string()],
                );
                println!(
                    "{}",
                    serde_json::to_string_pretty(&verdict)
                        .expect("serialização de veredito não pode falhar")
                );
                return ExitCode::from(1);
            }
        },
        (None, None) => String::new(),
    };

    let raw_json = if source == "-" {
        let mut buf = String::new();
        if let Err(err) = io::stdin().read_to_string(&mut buf) {
            let verdict = fail_verdict(
                vec![format!("FAIL_CLOSED: falha ao ler stdin: {err}")],
                Vec::new(),
                None,
                None,
                Vec::new(),
            );
            println!(
                "{}",
                serde_json::to_string_pretty(&verdict)
                    .expect("serialização de veredito não pode falhar")
            );
            return ExitCode::from(1);
        }
        buf
    } else {
        match fs::read_to_string(&source) {
            Ok(content) => content,
            Err(err) => {
                let verdict = fail_verdict(
                    vec![format!(
                        "FAIL_CLOSED: falha ao ler arquivo '{source}': {err}"
                    )],
                    Vec::new(),
                    None,
                    None,
                    Vec::new(),
                );
                println!(
                    "{}",
                    serde_json::to_string_pretty(&verdict)
                        .expect("serialização de veredito não pode falhar")
                );
                return ExitCode::from(1);
            }
        }
    };

    let verdict = verify_bundle_json_text(&raw_json, &resolved_pubkey);
    println!(
        "{}",
        serde_json::to_string_pretty(&verdict).expect("serialização de veredito não pode falhar")
    );

    if verdict.get("status").and_then(Value::as_str) == Some("PASS") {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn build_valid_canonical_bundle(profile: &str) -> (Value, String, SigningKey) {
        let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
        let pubkey_hex = encode_hex_lower(signing_key.verifying_key().as_bytes());

        let descriptor = serde_json::json!({
            "act_id": format!("act-{profile}-001"),
            "act_type": "ACTIVATE_OPTICAL_LINK",
            "package_id": "pkg-cpo-01",
            "chiplet_id": "chiplet-tfln-01",
            "lane_id": "lane-01",
            "wavelength_nm": 1550,
            "route": "route-prod-eu",
            "tenant": "tenant-alpha",
            "data_class": "restricted",
            "ietf_profile": profile,
            "policy_epoch": 7,
            "freshness_ns": 1_710_000_000_000_000_000u64,
            "revocation_state": "ACTIVE",
            "power_bound_mw": 250,
            "thermal_bound_c": 75,
            "nonce": "nonce-001",
        });

        let act_digest_hex = compute_act_digest_hex(&descriptor).expect("act_digest");
        let route_commitment_hex = compute_route_commitment_hex(
            &act_digest_hex,
            1550,
            "route-prod-eu",
            "tenant-alpha",
            "restricted",
            7,
            "wl-1550-01",
            "ocs-port-04",
        )
        .expect("route_commitment");

        let finality_receipt = serde_json::json!({
            "act_id": format!("act-{profile}-001"),
            "handle_id": "handle-single-use-01",
            "policy_epoch": 7,
            "safety_plane_epoch": 3,
            "route_commitment_hex": route_commitment_hex,
            "wavelength_id": "wl-1550-01",
            "switch_port": "ocs-port-04",
            "route": "route-prod-eu",
            "tenant": "tenant-alpha",
            "issued_at_ns": 1_710_000_000_010_000_000u64,
        });
        let receipt_digest_hex =
            compute_receipt_digest_hex(finality_receipt.as_object().unwrap()).expect("rcpt_digest");

        let hw_fp = "ab".repeat(32);
        let mut gnmi_evidence = serde_json::json!({
            "stream_id": "gnmi-cpo-stream-01",
            "cadence_ms": 50,
            "sampled_at_ns": 1_710_000_000_000_000_000u64,
            "observed_at_now_ns": 1_710_000_000_040_000_000u64,
            "pre_fec_ber_e12": 1_050_000,
            "baseline_ber_e12": 1_000_000,
            "observation_window_secs": 3_600,
            "tfln_bias_drift_mv": -45,
            "max_tfln_bias_drift_mv": 150,
            "measured_power_mw": 180,
            "measured_temp_c": 52,
            "hardware_fingerprint_hex": hw_fp,
            "sample_digest_hex": "",
        });
        let sample_digest_hex =
            compute_gnmi_sample_digest_hex(gnmi_evidence.as_object().unwrap()).expect("sample");
        gnmi_evidence["sample_digest_hex"] = Value::String(sample_digest_hex.clone());

        let egress_digest_hex =
            compute_egress_digest_hex("route-prod-eu", "tenant-alpha", "wl-1550-01", "ocs-port-04")
                .expect("egress");
        let mut io_fingerprint = serde_json::json!({
            "tap_id": "tap-edge-01",
            "route": "route-prod-eu",
            "tenant": "tenant-alpha",
            "wavelength_id": "wl-1550-01",
            "switch_port": "ocs-port-04",
            "egress_digest_hex": egress_digest_hex,
            "receipt_digest_hex": receipt_digest_hex,
            "captured_at_ns": 1_710_000_000_020_000_000u64,
            "fingerprint_digest_hex": "",
        });
        let fp_digest_hex =
            compute_io_fingerprint_digest_hex(io_fingerprint.as_object().unwrap()).expect("fp");
        io_fingerprint["fingerprint_digest_hex"] = Value::String(fp_digest_hex.clone());

        let mut ring6_chain = serde_json::json!({
            "escalation_path": RING6_PHOTONIC_ESCALATION_PATH,
            "reconciliation_route": V1_H5_RECONCILIATION_ROUTE,
            "verdict": "admitted",
            "prefec_ber_status": "NOMINAL",
            "bias_drift_status": "NOMINAL",
            "policy_epoch": 7,
            "safety_plane_epoch": 3,
            "chain_digest_hex": "",
        });
        let ring6_digest_hex = compute_ring6_chain_digest_hex(
            ring6_chain.as_object().unwrap(),
            &sample_digest_hex,
            &fp_digest_hex,
            &receipt_digest_hex,
        )
        .expect("ring6");
        ring6_chain["chain_digest_hex"] = Value::String(ring6_digest_hex);

        let (payload_digest_hex, policy_digest_hex, record_hash_hex, causal_parents_hex) =
            compute_v1_envelope_hashes(
                "photonic.finality.v1_h5",
                &act_digest_hex,
                7,
                3,
                "wl-1550-01",
                "ocs-port-04",
                &sample_digest_hex,
                &fp_digest_hex,
                &receipt_digest_hex,
            )
            .expect("v1");
        let v1_envelope = serde_json::json!({
            "record_hash_hex": record_hash_hex,
            "kind": "photonic.finality.v1_h5",
            "subject_hex": act_digest_hex,
            "payload_digest_hex": payload_digest_hex,
            "policy_digest_hex": policy_digest_hex,
            "causal_parents_hex": causal_parents_hex,
        });

        let mmr_root_hex = "cd".repeat(32);
        let h5_root_hex =
            compute_h5_root_hex(&record_hash_hex, 0, &mmr_root_hex, 7, 3).expect("h5_root");

        let mut bundle = serde_json::json!({
            "schema": PHOTONIC_H5_BUNDLE_SCHEMA,
            "profile": profile,
            "descriptor": descriptor,
            "finality_receipt": finality_receipt,
            "gnmi_evidence": gnmi_evidence,
            "io_fingerprint": io_fingerprint,
            "ring6_chain": ring6_chain,
            "v1_envelope": v1_envelope,
            "mmr_leaf_index": 0,
            "mmr_root_hex": mmr_root_hex,
            "h5_root_hex": h5_root_hex,
            "act_digest_hex": act_digest_hex,
            "receipt_digest_hex": receipt_digest_hex,
            "bundle_digest_hex": "",
            "public_key_hex": pubkey_hex,
            "signature_hex": "",
        });

        let unsigned_bytes =
            bundle_unsigned_cbor_bytes(bundle.as_object().unwrap()).expect("unsigned_cbor");
        let bundle_digest_hex = blake3_domain_hex(DOMAIN_H5_BUNDLE, &unsigned_bytes);
        let sig = signing_key.sign(&unsigned_bytes);
        bundle["bundle_digest_hex"] = Value::String(bundle_digest_hex);
        bundle["signature_hex"] = Value::String(encode_hex_lower(&sig.to_bytes()));

        (bundle, pubkey_hex, signing_key)
    }

    #[test]
    fn verifies_all_three_ietf_profiles_and_rejects_tampering() {
        for profile in ALLOWED_IETF_PROFILES {
            let (bundle, pubkey_hex, _) = build_valid_canonical_bundle(profile);
            let raw = serde_json::to_string(&bundle).unwrap();
            let verdict = verify_bundle_json_text(&raw, &pubkey_hex);
            assert_eq!(
                verdict["status"], "PASS",
                "perfil {profile} deveria passar: {verdict}"
            );
            assert_eq!(verdict["schema"], PHOTONIC_H5_VERDICT_SCHEMA);
        }

        // Adulteração de assinatura deve falhar em modo fail-closed.
        let (mut tampered, pubkey_hex, _) = build_valid_canonical_bundle("IETF-204");
        tampered["signature_hex"] = Value::String("ff".repeat(64));
        let verdict =
            verify_bundle_json_text(&serde_json::to_string(&tampered).unwrap(), &pubkey_hex);
        assert_eq!(verdict["status"], "FAIL_CLOSED");
    }

    #[test]
    fn rejects_gnmi_stale_cadence_and_phot_i12_violations() {
        // gNMI stale (> 100 ms)
        let (mut stale, pubkey_hex, _) = build_valid_canonical_bundle("IETF-205");
        stale["gnmi_evidence"]["observed_at_now_ns"] = Value::from(1_710_000_000_250_000_000u64);
        let v_stale = verify_bundle_json_text(&serde_json::to_string(&stale).unwrap(), &pubkey_hex);
        assert_eq!(v_stale["status"], "FAIL_CLOSED");

        // gNMI cadência > 100 ms
        let (mut slow, pubkey_hex, _) = build_valid_canonical_bundle("IETF-205");
        slow["gnmi_evidence"]["cadence_ms"] = Value::from(150u64);
        let v_slow = verify_bundle_json_text(&serde_json::to_string(&slow).unwrap(), &pubkey_hex);
        assert_eq!(v_slow["status"], "FAIL_CLOSED");

        // PHOT-I12 violado (>= 1 década/dia)
        let (mut ber, pubkey_hex, _) = build_valid_canonical_bundle("Optical-Lane-Activation");
        ber["gnmi_evidence"]["pre_fec_ber_e12"] = Value::from(10_000_000u64);
        let v_ber = verify_bundle_json_text(&serde_json::to_string(&ber).unwrap(), &pubkey_hex);
        assert_eq!(v_ber["status"], "FAIL_CLOSED");
    }

    #[test]
    fn rejects_trust_anchor_mismatch_missing_key_freshness_and_duplicate_keys() {
        let (bundle, pubkey_hex, _) = build_valid_canonical_bundle("IETF-204");
        let raw = serde_json::to_string(&bundle).unwrap();

        // Chave confiável ausente
        let v_missing = verify_bundle_json_text(&raw, "");
        assert_eq!(v_missing["status"], "FAIL_CLOSED");
        assert!(v_missing["rejection_codes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == REJECTION_TRUSTED_PUBKEY_MISSING));

        // Chave confiável divergente
        let other_key = SigningKey::from_bytes(&[0x99u8; 32]);
        let other_hex = encode_hex_lower(other_key.verifying_key().as_bytes());
        let v_untrusted = verify_bundle_json_text(&raw, &other_hex);
        assert_eq!(v_untrusted["status"], "FAIL_CLOSED");
        assert!(v_untrusted["rejection_codes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == REJECTION_UNTRUSTED_SIGNER_PUBKEY));

        // Freshness expirada/futura
        let (mut expired, _, _) = build_valid_canonical_bundle("IETF-204");
        expired["descriptor"]["freshness_ns"] = Value::from(1_710_000_000_090_000_000u64);
        let v_fresh =
            verify_bundle_json_text(&serde_json::to_string(&expired).unwrap(), &pubkey_hex);
        assert_eq!(v_fresh["status"], "FAIL_CLOSED");
        assert!(v_fresh["rejection_codes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == REJECTION_FRESHNESS_EXPIRED));

        // Freshness antiga (> MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS)
        let (mut aged, _, _) = build_valid_canonical_bundle("IETF-204");
        let observed_now = aged["gnmi_evidence"]["observed_at_now_ns"]
            .as_u64()
            .unwrap();
        aged["descriptor"]["freshness_ns"] =
            Value::from(observed_now - MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS - 1);
        let v_aged = verify_bundle_json_text(&serde_json::to_string(&aged).unwrap(), &pubkey_hex);
        assert_eq!(v_aged["status"], "FAIL_CLOSED");
        assert!(v_aged["rejection_codes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == REJECTION_FRESHNESS_EXPIRED));

        // Chave JSON duplicada
        let dup_json = format!(
            r#"{{"schema":"{PHOTONIC_H5_BUNDLE_SCHEMA}","schema":"{PHOTONIC_H5_BUNDLE_SCHEMA}"}}"#
        );
        let v_dup = verify_bundle_json_text(&dup_json, &pubkey_hex);
        assert_eq!(v_dup["status"], "FAIL_CLOSED");

        // Campo desconhecido injetado
        let mut extra = bundle.clone();
        extra
            .as_object_mut()
            .unwrap()
            .insert("evil".to_string(), Value::Bool(true));
        let v_extra = verify_bundle_json_text(&serde_json::to_string(&extra).unwrap(), &pubkey_hex);
        assert_eq!(v_extra["status"], "FAIL_CLOSED");
    }

    #[test]
    fn rejects_expired_descriptor_age_above_ceiling() {
        let (mut bundle, pubkey, _) = build_valid_canonical_bundle("IETF-204");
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
}
