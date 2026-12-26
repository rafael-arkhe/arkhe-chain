//! Verificador externo independente de bundles `PhotonicH5BundleV1` (Perfis IETF 204 / 205 /
//! Optical-Lane).
//!
//! Opera sem qualquer dependência de `arkhe-kernel`, `arkhe-core` ou `PhotonicFinalitySink`,
//! utilizando exclusivamente `serde_json`, `blake3` e `ed25519-dalek` para re-derivar de forma
//! independente a autorização a partir do bundle `H5` e da chave pública Ed25519 fornecida
//! externamente, em modo estritamente *fail-closed*.

#![deny(unsafe_code)]

use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::{self, Read};
use std::process::ExitCode;

const PHOTONIC_H5_BUNDLE_SCHEMA_V1: &str = "arkhe-photonic-h5-bundle/v1";
const PHOTONIC_H5_VERDICT_SCHEMA_V1: &str = "arkhe-photonic-h5-verdict/v1";
const RING6_PHOTONIC_ESCALATION_PATH: &str =
    "L4 -> RING 6 (R1-R9) [OPTICAL->R5, BIAS_DRIFT->R6, H5->R8, FINALITY->G0]";
const PHOTONIC_H5_RECONCILIATION_ROUTE: &str = "FS -> R6 -> H5 + OPTICAL_IO + V1";
const PHOTONIC_FS_STATE_CONSUMED: &str = "consumed";
const PHOTONIC_G0_DECISION_ALLOW: &str = "allow";
const MAX_ALLOWED_BIAS_DRIFT_CEILING_PPM: u64 = 10_000;
const MAX_DESCRIPTOR_FRESHNESS_WINDOW_SECS: u64 = 5;
const RING6_GENESIS_PREV_DIGEST_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

const DOMAIN_OPTICAL_CANDIDATE_ACT: &[u8] = b"ARKHE:PHOTONIC:CANDIDATE_ACT:v1\0";
const DOMAIN_RING6_BIAS_DRIFT: &[u8] = b"ARKHE:PHOTONIC:RING6_BIAS_DRIFT:v1\0";
const DOMAIN_H5_IO_RECONCILIATION: &[u8] = b"ARKHE:PHOTONIC:H5_IO_RECONCILIATION:v1\0";
const DOMAIN_FINALITY_RECEIPT: &[u8] = b"ARKHE:PHOTONIC:FINALITY_RECEIPT:v1\0";
const DOMAIN_AUTHORIZATION_DERIVATION: &[u8] = b"ARKHE:PHOTONIC:AUTHORIZATION:v1\0";
const DOMAIN_FINALITY_SIGNING: &[u8] = b"ARKHE:PHOTONIC:FINALITY_SIG:v1\0";

const VALID_PROFILES: &[&str] = &["IETF-204", "IETF-205", "Optical-Lane"];

const BUNDLE_KEYS: &[&str] = &[
    "candidate_act",
    "finality_receipt",
    "h5_reconciliation",
    "ring6_bias_drift",
    "schema",
];

const CANDIDATE_ACT_KEYS: &[&str] = &[
    "act_id",
    "candidate_act_digest",
    "input_fingerprint_blake3",
    "issued_at_unix",
    "lane_id",
    "output_fingerprint_blake3",
    "profile",
    "single_use_nonce_hex",
    "wavelength_nm",
];

const RING6_CHAIN_KEYS: &[&str] = &[
    "chain_head_digest",
    "entries",
    "escalation_path",
    "max_bias_drift_ppm",
    "policy_epoch",
    "safety_plane_epoch",
];

const RING6_ENTRY_KEYS: &[&str] = &[
    "bias_drift_ppm",
    "entry_digest",
    "observed_at_unix",
    "prev_entry_digest",
    "sequence",
];

const H5_RECONCILIATION_KEYS: &[&str] = &[
    "candidate_act_digest",
    "fs_state",
    "h5_anchor_digest",
    "input_fingerprint_blake3",
    "output_fingerprint_blake3",
    "policy_epoch",
    "reconciliation_route",
    "ring6_chain_head_digest",
    "safety_plane_epoch",
    "single_use_nonce_hex",
];

const FINALITY_RECEIPT_KEYS: &[&str] = &[
    "authorization_digest",
    "candidate_act_digest",
    "fs_state",
    "g0_decision",
    "h5_anchor_digest",
    "issued_at_unix",
    "profile",
    "receipt_digest",
    "receipt_id",
    "ring6_chain_head_digest",
    "signature_hex",
    "signer_key_id",
    "single_use_nonce_hex",
];

fn sort_json_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<&str, Value> = map
                .iter()
                .map(|(k, v)| (k.as_str(), sort_json_value(v)))
                .collect();
            let mut out = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.to_owned(), v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(sort_json_value).collect()),
        other => other.clone(),
    }
}

fn canonical_json_bytes(value: &Value) -> Vec<u8> {
    let normalized = sort_json_value(value);
    serde_json::to_vec(&normalized).expect("serialização JSON canônica não pode falhar")
}

fn blake3_domain_json_bytes(domain: &[u8], payload: &Value) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(&canonical_json_bytes(payload));
    *hasher.finalize().as_bytes()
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

fn is_valid_ascii_token(s: &str, max_len: usize) -> bool {
    !s.is_empty() && s.len() <= max_len && s.bytes().all(|b| (33..=126).contains(&b))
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

fn fail_verdict(
    errors: Vec<String>,
    checks_passed: Vec<String>,
    bundle_schema: Option<&str>,
    receipt_digest: Option<&str>,
) -> Value {
    let mut obj = Map::new();
    obj.insert(
        "schema".to_string(),
        Value::String(PHOTONIC_H5_VERDICT_SCHEMA_V1.to_string()),
    );
    obj.insert(
        "status".to_string(),
        Value::String("FAIL_CLOSED".to_string()),
    );
    if let Some(s) = bundle_schema {
        obj.insert("bundle_schema".to_string(), Value::String(s.to_string()));
    }
    if let Some(rd) = receipt_digest {
        obj.insert("receipt_digest".to_string(), Value::String(rd.to_string()));
    }
    obj.insert(
        "checks_passed".to_string(),
        Value::Array(checks_passed.into_iter().map(Value::String).collect()),
    );
    obj.insert(
        "errors".to_string(),
        Value::Array(errors.into_iter().map(Value::String).collect()),
    );
    Value::Object(obj)
}

/// Verifica de forma independente e *fail-closed* um bundle JSON bruto `PhotonicH5BundleV1`
/// contra a chave pública Ed25519 fornecida externamente em hexadecimal minúsculo (64 caracteres).
pub fn verify_bundle_json_text(raw_json: &str, pubkey_hex: &str) -> Value {
    let mut checks_passed = Vec::new();
    let mut errors = Vec::new();

    // 1. Valida e carrega a chave pública Ed25519 externa antes de confiar em qualquer campo.
    let pubkey_trimmed = pubkey_hex.trim();
    let pubkey_bytes = match decode_lower_hex_exact::<32>(pubkey_trimmed) {
        Ok(b) => b,
        Err(err) => {
            return fail_verdict(
                vec![format!(
                    "FAIL_CLOSED: chave pública Ed25519 inválida (--pubkey-hex): {err}"
                )],
                checks_passed,
                None,
                None,
            );
        }
    };
    let verifying_key = match VerifyingKey::from_bytes(&pubkey_bytes) {
        Ok(vk) => {
            checks_passed.push("external_ed25519_pubkey".to_string());
            vk
        }
        Err(err) => {
            return fail_verdict(
                vec![format!(
                    "FAIL_CLOSED: chave pública Ed25519 rejeitada: {err}"
                )],
                checks_passed,
                None,
                None,
            );
        }
    };

    // 2. Rejeita chaves JSON duplicadas e faz o parse estrito.
    if let Err(err) = check_no_duplicate_json_keys(raw_json) {
        return fail_verdict(
            vec![format!(
                "FAIL_CLOSED: JSON inválido ou com chaves duplicadas na entrada do bundle: {err}"
            )],
            checks_passed,
            None,
            None,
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
            );
        }
    };

    let Some(root_obj) = root_value.as_object() else {
        return fail_verdict(
            vec!["FAIL_CLOSED: raiz do bundle deve ser um objeto JSON".to_string()],
            checks_passed,
            None,
            None,
        );
    };

    let bundle_schema = root_obj.get("schema").and_then(Value::as_str);
    let receipt_digest_hint = root_obj
        .get("finality_receipt")
        .and_then(Value::as_object)
        .and_then(|r| r.get("receipt_digest"))
        .and_then(Value::as_str);

    if !check_exact_keys("bundle", root_obj, BUNDLE_KEYS, &mut errors) {
        return fail_verdict(errors, checks_passed, bundle_schema, receipt_digest_hint);
    }

    if bundle_schema != Some(PHOTONIC_H5_BUNDLE_SCHEMA_V1) {
        errors.push(format!(
            "FAIL_CLOSED: schema de bundle inválido '{}' (esperado '{}')",
            bundle_schema.unwrap_or("<ausente>"),
            PHOTONIC_H5_BUNDLE_SCHEMA_V1
        ));
    } else {
        checks_passed.push("schema_photonic_h5_v1".to_string());
    }

    // 3. Valida OpticalCandidateAct e recomputa candidate_act_digest.
    let Some(act_obj) = root_obj.get("candidate_act").and_then(Value::as_object) else {
        errors.push("FAIL_CLOSED: candidate_act deve ser um objeto JSON".to_string());
        return fail_verdict(errors, checks_passed, bundle_schema, receipt_digest_hint);
    };
    if !check_exact_keys("candidate_act", act_obj, CANDIDATE_ACT_KEYS, &mut errors) {
        return fail_verdict(errors, checks_passed, bundle_schema, receipt_digest_hint);
    }

    let act_id = get_str(act_obj, "act_id", "candidate_act", &mut errors);
    let act_profile = get_str(act_obj, "profile", "candidate_act", &mut errors);
    let lane_id = get_str(act_obj, "lane_id", "candidate_act", &mut errors);
    let wavelength_nm = get_u64(act_obj, "wavelength_nm", "candidate_act", &mut errors);
    let act_input_fp = get_str(
        act_obj,
        "input_fingerprint_blake3",
        "candidate_act",
        &mut errors,
    );
    let act_output_fp = get_str(
        act_obj,
        "output_fingerprint_blake3",
        "candidate_act",
        &mut errors,
    );
    let act_nonce = get_str(
        act_obj,
        "single_use_nonce_hex",
        "candidate_act",
        &mut errors,
    );
    let act_issued_at = get_u64(act_obj, "issued_at_unix", "candidate_act", &mut errors);
    let claimed_act_digest = get_str(
        act_obj,
        "candidate_act_digest",
        "candidate_act",
        &mut errors,
    );

    if !is_valid_ascii_token(act_id, 128) {
        errors.push("FAIL_CLOSED: candidate_act.act_id inválido".to_string());
    }
    if !VALID_PROFILES.contains(&act_profile) {
        errors.push(format!(
            "FAIL_CLOSED: candidate_act.profile inválido '{act_profile}' (esperado IETF-204, IETF-205 ou Optical-Lane)"
        ));
    }
    if !is_valid_ascii_token(lane_id, 64) {
        errors.push("FAIL_CLOSED: candidate_act.lane_id inválido".to_string());
    }
    if wavelength_nm.is_none_or(|w| w == 0 || w > u32::MAX as u64) {
        errors.push(
            "FAIL_CLOSED: candidate_act.wavelength_nm deve ser inteiro estritamente positivo (u32)"
                .to_string(),
        );
    }
    if !is_lower_hex_len(act_input_fp, 64) {
        errors.push(
            "FAIL_CLOSED: candidate_act.input_fingerprint_blake3 deve ter 64 hex minúsculos"
                .to_string(),
        );
    }
    if !is_lower_hex_len(act_output_fp, 64) {
        errors.push(
            "FAIL_CLOSED: candidate_act.output_fingerprint_blake3 deve ter 64 hex minúsculos"
                .to_string(),
        );
    }
    if !is_lower_hex_len(act_nonce, 32) {
        errors.push(
            "FAIL_CLOSED: candidate_act.single_use_nonce_hex deve ter 32 hex minúsculos"
                .to_string(),
        );
    }
    if !is_lower_hex_len(claimed_act_digest, 64) {
        errors.push(
            "FAIL_CLOSED: candidate_act.candidate_act_digest deve ter 64 hex minúsculos"
                .to_string(),
        );
    }

    if let (Some(wl), Some(ts)) = (wavelength_nm, act_issued_at) {
        let act_payload = serde_json::json!({
            "act_id": act_id,
            "input_fingerprint_blake3": act_input_fp,
            "issued_at_unix": ts,
            "lane_id": lane_id,
            "output_fingerprint_blake3": act_output_fp,
            "profile": act_profile,
            "single_use_nonce_hex": act_nonce,
            "wavelength_nm": wl,
        });
        let expected_act_digest = encode_hex_lower(&blake3_domain_json_bytes(
            DOMAIN_OPTICAL_CANDIDATE_ACT,
            &act_payload,
        ));
        if !constant_time_str_eq(claimed_act_digest, &expected_act_digest) {
            errors.push(
                "FAIL_CLOSED: candidate_act_digest divergente do cálculo canônico BLAKE3"
                    .to_string(),
            );
        } else {
            checks_passed.push("optical_candidate_act_digest".to_string());
        }
    }

    // 4. Valida cadeia Ring 6 de bias drift (monotonicidade, encadeamento, teto de drift).
    let Some(r6_obj) = root_obj.get("ring6_bias_drift").and_then(Value::as_object) else {
        errors.push("FAIL_CLOSED: ring6_bias_drift deve ser um objeto JSON".to_string());
        return fail_verdict(errors, checks_passed, bundle_schema, receipt_digest_hint);
    };
    if !check_exact_keys("ring6_bias_drift", r6_obj, RING6_CHAIN_KEYS, &mut errors) {
        return fail_verdict(errors, checks_passed, bundle_schema, receipt_digest_hint);
    }

    let r6_escalation = get_str(r6_obj, "escalation_path", "ring6_bias_drift", &mut errors);
    let r6_policy_epoch = get_u64(r6_obj, "policy_epoch", "ring6_bias_drift", &mut errors);
    let r6_safety_epoch = get_u64(
        r6_obj,
        "safety_plane_epoch",
        "ring6_bias_drift",
        &mut errors,
    );
    let r6_max_drift = get_u64(
        r6_obj,
        "max_bias_drift_ppm",
        "ring6_bias_drift",
        &mut errors,
    );
    let r6_chain_head = get_str(r6_obj, "chain_head_digest", "ring6_bias_drift", &mut errors);

    if r6_escalation != RING6_PHOTONIC_ESCALATION_PATH {
        errors.push("FAIL_CLOSED: ring6_bias_drift.escalation_path não canônico".to_string());
    }
    if r6_policy_epoch.is_none_or(|e| e < 1) {
        errors.push("FAIL_CLOSED: ring6_bias_drift.policy_epoch deve ser >= 1".to_string());
    }
    if r6_safety_epoch.is_none_or(|e| e < 1) {
        errors.push("FAIL_CLOSED: ring6_bias_drift.safety_plane_epoch deve ser >= 1".to_string());
    }
    if r6_max_drift.is_none_or(|m| m == 0 || m > MAX_ALLOWED_BIAS_DRIFT_CEILING_PPM) {
        errors.push(format!(
            "FAIL_CLOSED: ring6_bias_drift.max_bias_drift_ppm deve estar em 1..={MAX_ALLOWED_BIAS_DRIFT_CEILING_PPM}"
        ));
    }
    if !is_lower_hex_len(r6_chain_head, 64) {
        errors.push(
            "FAIL_CLOSED: ring6_bias_drift.chain_head_digest deve ter 64 hex minúsculos"
                .to_string(),
        );
    }

    let mut r6_entries_ok = true;
    let Some(entries) = r6_obj.get("entries").and_then(Value::as_array) else {
        errors.push("FAIL_CLOSED: ring6_bias_drift.entries deve ser um array JSON".to_string());
        return fail_verdict(errors, checks_passed, bundle_schema, receipt_digest_hint);
    };
    if entries.is_empty() {
        errors.push("FAIL_CLOSED: ring6_bias_drift.entries não pode ser vazio".to_string());
        r6_entries_ok = false;
    } else {
        let mut expected_prev = RING6_GENESIS_PREV_DIGEST_HEX.to_string();
        let mut last_observed_at = 0u64;
        for (idx, item) in entries.iter().enumerate() {
            let ctx = format!("ring6_bias_drift.entries[{idx}]");
            let Some(entry_obj) = item.as_object() else {
                errors.push(format!("FAIL_CLOSED: {ctx} deve ser um objeto JSON"));
                r6_entries_ok = false;
                continue;
            };
            if !check_exact_keys(&ctx, entry_obj, RING6_ENTRY_KEYS, &mut errors) {
                r6_entries_ok = false;
                continue;
            }
            let seq = get_u64(entry_obj, "sequence", &ctx, &mut errors);
            let prev = get_str(entry_obj, "prev_entry_digest", &ctx, &mut errors);
            let drift = get_i64(entry_obj, "bias_drift_ppm", &ctx, &mut errors);
            let obs_at = get_u64(entry_obj, "observed_at_unix", &ctx, &mut errors);
            let claimed_entry_digest = get_str(entry_obj, "entry_digest", &ctx, &mut errors);

            if seq != Some(idx as u64) {
                errors.push(format!(
                    "FAIL_CLOSED: {ctx}.sequence deve ser estritamente sequencial (esperado {idx})"
                ));
                r6_entries_ok = false;
            }
            if !constant_time_str_eq(prev, &expected_prev) {
                errors.push(format!(
                    "FAIL_CLOSED: {ctx}.prev_entry_digest quebra o encadeamento Ring 6"
                ));
                r6_entries_ok = false;
            }
            if let (Some(d), Some(max_d)) = (drift, r6_max_drift) {
                if d.unsigned_abs() > max_d {
                    errors.push(format!(
                        "FAIL_CLOSED: {ctx}.bias_drift_ppm ({d}) excede max_bias_drift_ppm ({max_d})"
                    ));
                    r6_entries_ok = false;
                }
            } else {
                r6_entries_ok = false;
            }
            if let Some(ts) = obs_at {
                if idx > 0 && ts < last_observed_at {
                    errors.push(format!(
                        "FAIL_CLOSED: {ctx}.observed_at_unix retrocedeu no tempo"
                    ));
                    r6_entries_ok = false;
                }
                last_observed_at = ts;
            } else {
                r6_entries_ok = false;
            }
            if !is_lower_hex_len(claimed_entry_digest, 64) {
                errors.push(format!(
                    "FAIL_CLOSED: {ctx}.entry_digest deve ter 64 hex minúsculos"
                ));
                r6_entries_ok = false;
            }

            if let (Some(s), Some(d), Some(ts)) = (seq, drift, obs_at) {
                let entry_payload = serde_json::json!({
                    "bias_drift_ppm": d,
                    "observed_at_unix": ts,
                    "prev_entry_digest": prev,
                    "sequence": s,
                });
                let expected_entry_digest = encode_hex_lower(&blake3_domain_json_bytes(
                    DOMAIN_RING6_BIAS_DRIFT,
                    &entry_payload,
                ));
                if !constant_time_str_eq(claimed_entry_digest, &expected_entry_digest) {
                    errors.push(format!(
                        "FAIL_CLOSED: {ctx}.entry_digest divergente do cálculo canônico BLAKE3"
                    ));
                    r6_entries_ok = false;
                }
                expected_prev = expected_entry_digest;
            }
        }
        if r6_entries_ok && !constant_time_str_eq(r6_chain_head, &expected_prev) {
            errors.push(
                "FAIL_CLOSED: ring6_bias_drift.chain_head_digest diverge do último elo da cadeia"
                    .to_string(),
            );
            r6_entries_ok = false;
        }
    }
    if r6_entries_ok && errors.is_empty() {
        checks_passed.push("ring6_bias_drift_chain".to_string());
    }

    // 5. Valida reconciliação de fingerprints de I/O em H5 e recomputa h5_anchor_digest.
    let Some(h5_obj) = root_obj.get("h5_reconciliation").and_then(Value::as_object) else {
        errors.push("FAIL_CLOSED: h5_reconciliation deve ser um objeto JSON".to_string());
        return fail_verdict(errors, checks_passed, bundle_schema, receipt_digest_hint);
    };
    if !check_exact_keys(
        "h5_reconciliation",
        h5_obj,
        H5_RECONCILIATION_KEYS,
        &mut errors,
    ) {
        return fail_verdict(errors, checks_passed, bundle_schema, receipt_digest_hint);
    }

    let h5_route = get_str(
        h5_obj,
        "reconciliation_route",
        "h5_reconciliation",
        &mut errors,
    );
    let h5_fs_state = get_str(h5_obj, "fs_state", "h5_reconciliation", &mut errors);
    let h5_act_digest = get_str(
        h5_obj,
        "candidate_act_digest",
        "h5_reconciliation",
        &mut errors,
    );
    let h5_input_fp = get_str(
        h5_obj,
        "input_fingerprint_blake3",
        "h5_reconciliation",
        &mut errors,
    );
    let h5_output_fp = get_str(
        h5_obj,
        "output_fingerprint_blake3",
        "h5_reconciliation",
        &mut errors,
    );
    let h5_r6_head = get_str(
        h5_obj,
        "ring6_chain_head_digest",
        "h5_reconciliation",
        &mut errors,
    );
    let h5_nonce = get_str(
        h5_obj,
        "single_use_nonce_hex",
        "h5_reconciliation",
        &mut errors,
    );
    let h5_policy_epoch = get_u64(h5_obj, "policy_epoch", "h5_reconciliation", &mut errors);
    let h5_safety_epoch = get_u64(
        h5_obj,
        "safety_plane_epoch",
        "h5_reconciliation",
        &mut errors,
    );
    let claimed_h5_anchor = get_str(h5_obj, "h5_anchor_digest", "h5_reconciliation", &mut errors);

    if h5_route != PHOTONIC_H5_RECONCILIATION_ROUTE {
        errors.push("FAIL_CLOSED: h5_reconciliation.reconciliation_route não canônica".to_string());
    }
    if h5_fs_state != PHOTONIC_FS_STATE_CONSUMED {
        errors.push(format!(
            "FAIL_CLOSED: h5_reconciliation.fs_state deve ser '{PHOTONIC_FS_STATE_CONSUMED}' (recebido '{h5_fs_state}')"
        ));
    }
    if !constant_time_str_eq(h5_act_digest, claimed_act_digest) {
        errors.push(
            "FAIL_CLOSED: h5_reconciliation.candidate_act_digest diverge de candidate_act"
                .to_string(),
        );
    }
    if !constant_time_str_eq(h5_input_fp, act_input_fp) {
        errors.push(
            "FAIL_CLOSED: h5_reconciliation.input_fingerprint_blake3 diverge de candidate_act"
                .to_string(),
        );
    }
    if !constant_time_str_eq(h5_output_fp, act_output_fp) {
        errors.push(
            "FAIL_CLOSED: h5_reconciliation.output_fingerprint_blake3 diverge de candidate_act"
                .to_string(),
        );
    }
    if !constant_time_str_eq(h5_r6_head, r6_chain_head) {
        errors.push(
            "FAIL_CLOSED: h5_reconciliation.ring6_chain_head_digest diverge de ring6_bias_drift"
                .to_string(),
        );
    }
    if !constant_time_str_eq(h5_nonce, act_nonce) {
        errors.push(
            "FAIL_CLOSED: h5_reconciliation.single_use_nonce_hex diverge de candidate_act"
                .to_string(),
        );
    }
    if h5_policy_epoch != r6_policy_epoch {
        errors.push(
            "FAIL_CLOSED: h5_reconciliation.policy_epoch diverge de ring6_bias_drift".to_string(),
        );
    }
    if h5_safety_epoch != r6_safety_epoch {
        errors.push(
            "FAIL_CLOSED: h5_reconciliation.safety_plane_epoch diverge de ring6_bias_drift"
                .to_string(),
        );
    }
    if !is_lower_hex_len(claimed_h5_anchor, 64) {
        errors.push(
            "FAIL_CLOSED: h5_reconciliation.h5_anchor_digest deve ter 64 hex minúsculos"
                .to_string(),
        );
    }

    if let (Some(pe), Some(se)) = (h5_policy_epoch, h5_safety_epoch) {
        let h5_payload = serde_json::json!({
            "candidate_act_digest": h5_act_digest,
            "fs_state": h5_fs_state,
            "input_fingerprint_blake3": h5_input_fp,
            "output_fingerprint_blake3": h5_output_fp,
            "policy_epoch": pe,
            "reconciliation_route": h5_route,
            "ring6_chain_head_digest": h5_r6_head,
            "safety_plane_epoch": se,
            "single_use_nonce_hex": h5_nonce,
        });
        let expected_h5 = encode_hex_lower(&blake3_domain_json_bytes(
            DOMAIN_H5_IO_RECONCILIATION,
            &h5_payload,
        ));
        if !constant_time_str_eq(claimed_h5_anchor, &expected_h5) {
            errors.push(
                "FAIL_CLOSED: h5_anchor_digest divergente do cálculo canônico BLAKE3".to_string(),
            );
        } else {
            checks_passed.push("h5_io_fingerprint_reconciliation".to_string());
        }
    }

    // 6. Valida FinalityReceipt, re-deriva receipt_digest e authorization_digest, e verifica Ed25519.
    let Some(rcpt_obj) = root_obj.get("finality_receipt").and_then(Value::as_object) else {
        errors.push("FAIL_CLOSED: finality_receipt deve ser um objeto JSON".to_string());
        return fail_verdict(errors, checks_passed, bundle_schema, receipt_digest_hint);
    };
    if !check_exact_keys(
        "finality_receipt",
        rcpt_obj,
        FINALITY_RECEIPT_KEYS,
        &mut errors,
    ) {
        return fail_verdict(errors, checks_passed, bundle_schema, receipt_digest_hint);
    }

    let rcpt_id = get_str(rcpt_obj, "receipt_id", "finality_receipt", &mut errors);
    let rcpt_profile = get_str(rcpt_obj, "profile", "finality_receipt", &mut errors);
    let rcpt_fs_state = get_str(rcpt_obj, "fs_state", "finality_receipt", &mut errors);
    let rcpt_g0 = get_str(rcpt_obj, "g0_decision", "finality_receipt", &mut errors);
    let rcpt_act_digest = get_str(
        rcpt_obj,
        "candidate_act_digest",
        "finality_receipt",
        &mut errors,
    );
    let rcpt_r6_head = get_str(
        rcpt_obj,
        "ring6_chain_head_digest",
        "finality_receipt",
        &mut errors,
    );
    let rcpt_h5_anchor = get_str(
        rcpt_obj,
        "h5_anchor_digest",
        "finality_receipt",
        &mut errors,
    );
    let rcpt_nonce = get_str(
        rcpt_obj,
        "single_use_nonce_hex",
        "finality_receipt",
        &mut errors,
    );
    let rcpt_issued_at = get_u64(rcpt_obj, "issued_at_unix", "finality_receipt", &mut errors);
    let rcpt_key_id = get_str(rcpt_obj, "signer_key_id", "finality_receipt", &mut errors);
    let claimed_rcpt_digest = get_str(rcpt_obj, "receipt_digest", "finality_receipt", &mut errors);
    let claimed_auth_digest = get_str(
        rcpt_obj,
        "authorization_digest",
        "finality_receipt",
        &mut errors,
    );
    let sig_hex = get_str(rcpt_obj, "signature_hex", "finality_receipt", &mut errors);

    if rcpt_profile != act_profile {
        errors.push("FAIL_CLOSED: finality_receipt.profile diverge de candidate_act".to_string());
    }
    if rcpt_fs_state != PHOTONIC_FS_STATE_CONSUMED {
        errors.push(format!(
            "FAIL_CLOSED: finality_receipt.fs_state deve ser '{PHOTONIC_FS_STATE_CONSUMED}' (recebido '{rcpt_fs_state}')"
        ));
    }
    if rcpt_g0 != PHOTONIC_G0_DECISION_ALLOW {
        errors.push(format!(
            "FAIL_CLOSED: finality_receipt.g0_decision deve ser '{PHOTONIC_G0_DECISION_ALLOW}' (recebido '{rcpt_g0}')"
        ));
    }
    if !constant_time_str_eq(rcpt_act_digest, claimed_act_digest) {
        errors.push(
            "FAIL_CLOSED: finality_receipt.candidate_act_digest diverge de candidate_act"
                .to_string(),
        );
    }
    if !constant_time_str_eq(rcpt_r6_head, r6_chain_head) {
        errors.push(
            "FAIL_CLOSED: finality_receipt.ring6_chain_head_digest diverge de ring6_bias_drift"
                .to_string(),
        );
    }
    if !constant_time_str_eq(rcpt_h5_anchor, claimed_h5_anchor) {
        errors.push(
            "FAIL_CLOSED: finality_receipt.h5_anchor_digest diverge de h5_reconciliation"
                .to_string(),
        );
    }
    if !constant_time_str_eq(rcpt_nonce, act_nonce) {
        errors.push(
            "FAIL_CLOSED: finality_receipt.single_use_nonce_hex diverge de candidate_act"
                .to_string(),
        );
    }
    if let (Some(r_ts), Some(a_ts)) = (rcpt_issued_at, act_issued_at) {
        if r_ts < a_ts {
            errors.push(
                "FAIL_CLOSED [FRESHNESS_EXPIRED]: finality_receipt.issued_at_unix anterior a candidate_act.issued_at_unix"
                    .to_string(),
            );
        } else if r_ts.saturating_sub(a_ts) > MAX_DESCRIPTOR_FRESHNESS_WINDOW_SECS {
            errors.push(format!(
                "FAIL_CLOSED [FRESHNESS_EXPIRED]: idade do descritor ({} s) excede teto máximo ({MAX_DESCRIPTOR_FRESHNESS_WINDOW_SECS} s)",
                r_ts.saturating_sub(a_ts)
            ));
        }
    }
    if !is_valid_ascii_token(rcpt_key_id, 128) {
        errors.push("FAIL_CLOSED: finality_receipt.signer_key_id inválido".to_string());
    }

    if !errors.is_empty() {
        return fail_verdict(errors, checks_passed, bundle_schema, receipt_digest_hint);
    }

    // Recomputação independente do receipt_digest.
    let rcpt_payload = serde_json::json!({
        "candidate_act_digest": rcpt_act_digest,
        "fs_state": rcpt_fs_state,
        "g0_decision": rcpt_g0,
        "h5_anchor_digest": rcpt_h5_anchor,
        "issued_at_unix": rcpt_issued_at.expect("verificado acima"),
        "profile": rcpt_profile,
        "ring6_chain_head_digest": rcpt_r6_head,
        "signer_key_id": rcpt_key_id,
        "single_use_nonce_hex": rcpt_nonce,
    });
    let expected_rcpt_bytes = blake3_domain_json_bytes(DOMAIN_FINALITY_RECEIPT, &rcpt_payload);
    let expected_rcpt_hex = encode_hex_lower(&expected_rcpt_bytes);
    if !constant_time_str_eq(claimed_rcpt_digest, &expected_rcpt_hex)
        || !constant_time_str_eq(rcpt_id, &expected_rcpt_hex)
    {
        errors.push(
            "FAIL_CLOSED: receipt_digest ou receipt_id divergente do cálculo canônico BLAKE3"
                .to_string(),
        );
    } else {
        checks_passed.push("finality_receipt_digest".to_string());
    }

    // Re-derivação independente de authorization_digest vinculado à chave pública externa.
    let auth_payload = serde_json::json!({
        "candidate_act_digest": rcpt_act_digest,
        "h5_anchor_digest": rcpt_h5_anchor,
        "profile": rcpt_profile,
        "receipt_digest": expected_rcpt_hex,
        "ring6_chain_head_digest": rcpt_r6_head,
        "signer_public_key_hex": pubkey_trimmed,
    });
    let expected_auth_bytes =
        blake3_domain_json_bytes(DOMAIN_AUTHORIZATION_DERIVATION, &auth_payload);
    let expected_auth_hex = encode_hex_lower(&expected_auth_bytes);
    if !constant_time_str_eq(claimed_auth_digest, &expected_auth_hex) {
        errors.push(
            "FAIL_CLOSED: authorization_digest divergente da re-derivação independente com a chave pública"
                .to_string(),
        );
    } else {
        checks_passed.push("authorization_rederivation".to_string());
    }

    // Verificação estrita da assinatura Ed25519 sobre DOMAIN_FINALITY_SIGNING || receipt_digest || authorization_digest.
    match decode_lower_hex_exact::<64>(sig_hex) {
        Ok(sig_bytes) => {
            let signature = Signature::from_bytes(&sig_bytes);
            let mut signing_msg = Vec::with_capacity(DOMAIN_FINALITY_SIGNING.len() + 64);
            signing_msg.extend_from_slice(DOMAIN_FINALITY_SIGNING);
            signing_msg.extend_from_slice(&expected_rcpt_bytes);
            signing_msg.extend_from_slice(&expected_auth_bytes);
            if verifying_key
                .verify_strict(&signing_msg, &signature)
                .is_ok()
            {
                checks_passed.push("ed25519_strict_signature".to_string());
            } else {
                errors.push(
                    "FAIL_CLOSED: assinatura Ed25519 inválida para o bundle H5 e chave pública fornecida"
                        .to_string(),
                );
            }
        }
        Err(err) => {
            errors.push(format!(
                "FAIL_CLOSED: finality_receipt.signature_hex inválido: {err}"
            ));
        }
    }

    if !errors.is_empty() {
        return fail_verdict(errors, checks_passed, bundle_schema, receipt_digest_hint);
    }

    serde_json::json!({
        "schema": PHOTONIC_H5_VERDICT_SCHEMA_V1,
        "status": "PASS",
        "bundle_schema": PHOTONIC_H5_BUNDLE_SCHEMA_V1,
        "profile": rcpt_profile,
        "receipt_digest": expected_rcpt_hex,
        "derived_authorization_digest": expected_auth_hex,
        "checks_passed": checks_passed,
        "errors": [],
    })
}

fn parse_cli_args(args: &[String]) -> Result<(String, String), String> {
    let mut bundle_path: Option<String> = None;
    let mut pubkey_hex: Option<String> = None;
    let mut pubkey_file: Option<String> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--bundle" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "argumento ausente para --bundle".to_string())?;
                bundle_path = Some(val.clone());
            }
            "--pubkey-hex" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "argumento ausente para --pubkey-hex".to_string())?;
                pubkey_hex = Some(val.clone());
            }
            "--pubkey-file" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "argumento ausente para --pubkey-file".to_string())?;
                pubkey_file = Some(val.clone());
            }
            "-h" | "--help" => {
                return Err(
                    "uso: photonic-h5-verifier --bundle <caminho|-> (--pubkey-hex <64hex> | --pubkey-file <caminho>)"
                        .to_string(),
                );
            }
            other => {
                return Err(format!("argumento CLI desconhecido: {other}"));
            }
        }
        i += 1;
    }

    let bundle =
        bundle_path.ok_or_else(|| "parâmetro obrigatório ausente: --bundle".to_string())?;
    let pubkey = match (pubkey_hex, pubkey_file) {
        (Some(hex_str), None) => hex_str,
        (None, Some(path)) => fs::read_to_string(&path)
            .map_err(|e| format!("falha ao ler arquivo de chave pública '{path}': {e}"))?,
        (Some(_), Some(_)) => {
            return Err("informe apenas --pubkey-hex OU --pubkey-file, não ambos".to_string());
        }
        (None, None) => {
            return Err(
                "parâmetro obrigatório ausente: informe --pubkey-hex ou --pubkey-file".to_string(),
            );
        }
    };
    Ok((bundle, pubkey))
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let (bundle_path, pubkey_hex) = match parse_cli_args(&args) {
        Ok(parsed) => parsed,
        Err(err) => {
            let verdict = fail_verdict(vec![format!("FAIL_CLOSED: {err}")], Vec::new(), None, None);
            println!("{}", serde_json::to_string(&verdict).expect("JSON válido"));
            return ExitCode::from(1);
        }
    };

    let raw_bundle = if bundle_path == "-" {
        let mut buf = String::new();
        match io::stdin().read_to_string(&mut buf) {
            Ok(_) => buf,
            Err(err) => {
                let verdict = fail_verdict(
                    vec![format!("FAIL_CLOSED: falha ao ler bundle via stdin: {err}")],
                    Vec::new(),
                    None,
                    None,
                );
                println!("{}", serde_json::to_string(&verdict).expect("JSON válido"));
                return ExitCode::from(1);
            }
        }
    } else {
        match fs::read_to_string(&bundle_path) {
            Ok(content) => content,
            Err(err) => {
                let verdict = fail_verdict(
                    vec![format!(
                        "FAIL_CLOSED: falha ao ler arquivo de bundle '{bundle_path}': {err}"
                    )],
                    Vec::new(),
                    None,
                    None,
                );
                println!("{}", serde_json::to_string(&verdict).expect("JSON válido"));
                return ExitCode::from(1);
            }
        }
    };

    let verdict = verify_bundle_json_text(&raw_bundle, &pubkey_hex);
    let passed = verdict.get("status").and_then(Value::as_str) == Some("PASS");
    println!("{}", serde_json::to_string(&verdict).expect("JSON válido"));
    if passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn build_valid_bundle(profile: &str, seed: [u8; 32]) -> (Value, String) {
        let signing_key = SigningKey::from_bytes(&seed);
        let pubkey_hex = encode_hex_lower(&signing_key.verifying_key().to_bytes());
        let nonce_hex = "fedcba9876543210fedcba9876543210";
        let input_fp = encode_hex_lower(blake3::hash(b"in-frame").as_bytes());
        let output_fp = encode_hex_lower(blake3::hash(b"out-frame").as_bytes());

        let act_unsigned = serde_json::json!({
            "act_id": "act-unit-01",
            "input_fingerprint_blake3": input_fp,
            "issued_at_unix": 1_766_500_200u64,
            "lane_id": "lane-01",
            "output_fingerprint_blake3": output_fp,
            "profile": profile,
            "single_use_nonce_hex": nonce_hex,
            "wavelength_nm": 1550u64,
        });
        let act_digest = encode_hex_lower(&blake3_domain_json_bytes(
            DOMAIN_OPTICAL_CANDIDATE_ACT,
            &act_unsigned,
        ));

        let e0_unsigned = serde_json::json!({
            "bias_drift_ppm": 12i64,
            "observed_at_unix": 1_766_500_190u64,
            "prev_entry_digest": RING6_GENESIS_PREV_DIGEST_HEX,
            "sequence": 0u64,
        });
        let e0_digest = encode_hex_lower(&blake3_domain_json_bytes(
            DOMAIN_RING6_BIAS_DRIFT,
            &e0_unsigned,
        ));

        let h5_unsigned = serde_json::json!({
            "candidate_act_digest": act_digest,
            "fs_state": PHOTONIC_FS_STATE_CONSUMED,
            "input_fingerprint_blake3": input_fp,
            "output_fingerprint_blake3": output_fp,
            "policy_epoch": 3u64,
            "reconciliation_route": PHOTONIC_H5_RECONCILIATION_ROUTE,
            "ring6_chain_head_digest": e0_digest,
            "safety_plane_epoch": 2u64,
            "single_use_nonce_hex": nonce_hex,
        });
        let h5_anchor = encode_hex_lower(&blake3_domain_json_bytes(
            DOMAIN_H5_IO_RECONCILIATION,
            &h5_unsigned,
        ));

        let rcpt_unsigned = serde_json::json!({
            "candidate_act_digest": act_digest,
            "fs_state": PHOTONIC_FS_STATE_CONSUMED,
            "g0_decision": PHOTONIC_G0_DECISION_ALLOW,
            "h5_anchor_digest": h5_anchor,
            "issued_at_unix": 1_766_500_205u64,
            "profile": profile,
            "ring6_chain_head_digest": e0_digest,
            "signer_key_id": "unit-k1",
            "single_use_nonce_hex": nonce_hex,
        });
        let rcpt_bytes = blake3_domain_json_bytes(DOMAIN_FINALITY_RECEIPT, &rcpt_unsigned);
        let rcpt_hex = encode_hex_lower(&rcpt_bytes);

        let auth_payload = serde_json::json!({
            "candidate_act_digest": act_digest,
            "h5_anchor_digest": h5_anchor,
            "profile": profile,
            "receipt_digest": rcpt_hex,
            "ring6_chain_head_digest": e0_digest,
            "signer_public_key_hex": pubkey_hex,
        });
        let auth_bytes = blake3_domain_json_bytes(DOMAIN_AUTHORIZATION_DERIVATION, &auth_payload);
        let auth_hex = encode_hex_lower(&auth_bytes);

        let mut msg = Vec::with_capacity(DOMAIN_FINALITY_SIGNING.len() + 64);
        msg.extend_from_slice(DOMAIN_FINALITY_SIGNING);
        msg.extend_from_slice(&rcpt_bytes);
        msg.extend_from_slice(&auth_bytes);
        let sig_hex = encode_hex_lower(&signing_key.sign(&msg).to_bytes());

        let bundle = serde_json::json!({
            "schema": PHOTONIC_H5_BUNDLE_SCHEMA_V1,
            "candidate_act": {
                "act_id": "act-unit-01",
                "profile": profile,
                "lane_id": "lane-01",
                "wavelength_nm": 1550u64,
                "input_fingerprint_blake3": input_fp,
                "output_fingerprint_blake3": output_fp,
                "single_use_nonce_hex": nonce_hex,
                "issued_at_unix": 1_766_500_200u64,
                "candidate_act_digest": act_digest,
            },
            "ring6_bias_drift": {
                "escalation_path": RING6_PHOTONIC_ESCALATION_PATH,
                "policy_epoch": 3u64,
                "safety_plane_epoch": 2u64,
                "max_bias_drift_ppm": 100u64,
                "entries": [{
                    "sequence": 0u64,
                    "prev_entry_digest": RING6_GENESIS_PREV_DIGEST_HEX,
                    "bias_drift_ppm": 12i64,
                    "observed_at_unix": 1_766_500_190u64,
                    "entry_digest": e0_digest,
                }],
                "chain_head_digest": e0_digest,
            },
            "h5_reconciliation": {
                "reconciliation_route": PHOTONIC_H5_RECONCILIATION_ROUTE,
                "fs_state": PHOTONIC_FS_STATE_CONSUMED,
                "candidate_act_digest": act_digest,
                "input_fingerprint_blake3": input_fp,
                "output_fingerprint_blake3": output_fp,
                "ring6_chain_head_digest": e0_digest,
                "single_use_nonce_hex": nonce_hex,
                "policy_epoch": 3u64,
                "safety_plane_epoch": 2u64,
                "h5_anchor_digest": h5_anchor,
            },
            "finality_receipt": {
                "receipt_id": rcpt_hex,
                "profile": profile,
                "fs_state": PHOTONIC_FS_STATE_CONSUMED,
                "g0_decision": PHOTONIC_G0_DECISION_ALLOW,
                "candidate_act_digest": act_digest,
                "ring6_chain_head_digest": e0_digest,
                "h5_anchor_digest": h5_anchor,
                "single_use_nonce_hex": nonce_hex,
                "issued_at_unix": 1_766_500_205u64,
                "signer_key_id": "unit-k1",
                "receipt_digest": rcpt_hex,
                "authorization_digest": auth_hex,
                "signature_hex": sig_hex,
            }
        });
        (bundle, pubkey_hex)
    }

    #[test]
    fn accepts_valid_bundles_for_all_profiles() {
        for profile in VALID_PROFILES {
            let (bundle, pubkey) = build_valid_bundle(profile, [7u8; 32]);
            let verdict = verify_bundle_json_text(&bundle.to_string(), &pubkey);
            assert_eq!(verdict["status"], "PASS", "perfil {profile}: {verdict}");
            assert_eq!(
                verdict["derived_authorization_digest"],
                bundle["finality_receipt"]["authorization_digest"]
            );
        }
    }

    #[test]
    fn rejects_duplicate_json_keys_fail_closed() {
        let (bundle, pubkey) = build_valid_bundle("IETF-204", [7u8; 32]);
        let raw = bundle.to_string();
        let dup = format!(r#"{{"schema":"rogue",{}"#, &raw[1..]);
        let verdict = verify_bundle_json_text(&dup, &pubkey);
        assert_eq!(verdict["status"], "FAIL_CLOSED");
    }

    #[test]
    fn rejects_non_consumed_fs_state_and_denied_g0() {
        let (mut bundle, pubkey) = build_valid_bundle("IETF-205", [9u8; 32]);
        bundle["h5_reconciliation"]["fs_state"] = Value::String("pending".to_string());
        let verdict = verify_bundle_json_text(&bundle.to_string(), &pubkey);
        assert_eq!(verdict["status"], "FAIL_CLOSED");

        let (mut bundle2, pubkey2) = build_valid_bundle("Optical-Lane", [9u8; 32]);
        bundle2["finality_receipt"]["g0_decision"] = Value::String("deny".to_string());
        let verdict2 = verify_bundle_json_text(&bundle2.to_string(), &pubkey2);
        assert_eq!(verdict2["status"], "FAIL_CLOSED");
    }

    #[test]
    fn rejects_invalid_pubkey_and_signature_tampering() {
        let (bundle, _) = build_valid_bundle("IETF-204", [1u8; 32]);
        let verdict_bad_hex = verify_bundle_json_text(&bundle.to_string(), "not-hex");
        assert_eq!(verdict_bad_hex["status"], "FAIL_CLOSED");

        let (_, other_pub) = build_valid_bundle("IETF-204", [2u8; 32]);
        let verdict_wrong_key = verify_bundle_json_text(&bundle.to_string(), &other_pub);
        assert_eq!(verdict_wrong_key["status"], "FAIL_CLOSED");
    }

    #[test]
    fn rejects_expired_descriptor_age_above_ceiling() {
        let (mut bundle, pubkey) = build_valid_bundle("IETF-204", [3u8; 32]);
        bundle["candidate_act"]["issued_at_unix"] = Value::from(1u64);
        let verdict = verify_bundle_json_text(&bundle.to_string(), &pubkey);
        assert_eq!(verdict["status"], "FAIL_CLOSED", "{verdict}");
        let errs = verdict["errors"].as_array().expect("errors deve ser array");
        assert!(
            errs.iter()
                .any(|e| { e.as_str().is_some_and(|s| s.contains("FRESHNESS_EXPIRED")) }),
            "esperado erro FRESHNESS_EXPIRED: {verdict}"
        );
    }
}
