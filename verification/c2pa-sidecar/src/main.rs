use arkhe_verify_core::c2pa::jumbf::verify_c2pa_asset_offline;
use arkhe_verify_core::c2pa::signature::{dsse_pae, DsseReceipt, DsseSignature};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

pub const PROFILE: &str = "arkhe-c2pa-sidecar-standard-v1";
pub const MAX_STDIN_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_ASSET_BYTES: usize = 12 * 1024 * 1024;
pub const MAX_TRUST_ANCHORS_BYTES: usize = 256 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarRequest {
    pub schema: u32,
    pub asset_base64: String,
    pub mime_type: String,
    /// Âncoras de confiança PEM (certificados X.509) fornecidas via stdin.
    ///
    /// Rejeitado explicitamente (fail-closed) quando `--trust-anchors` estiver
    /// configurado pelo operador, impedindo que o payload stdin sobrescreva
    /// as âncoras de confiança fixadas na linha de comando.
    #[serde(default)]
    pub trust_anchors_pem: Option<String>,
    #[serde(default)]
    pub expected_claim_canonical_sha256: Option<String>,
    #[serde(default)]
    pub vector_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SidecarSigner {
    pub key_id: String,
    pub signing_key: SigningKey,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SidecarStandardVerdict {
    pub schema: u32,
    pub profile: String,
    pub status: String,
    pub c2pa_standard_validation: String,
    pub provenance_verification: String,
    pub asset_sha256: String,
    pub trust_anchors_sha256: String,
    pub claim_canonical_sha256: Option<String>,
    pub manifest_label: Option<String>,
    pub signer_subject: Option<String>,
    pub issuer: Option<String>,
    pub signature_algorithm: Option<String>,
    pub trust_chain_valid: bool,
    pub ocsp_network_disabled: bool,
    pub vector_id: Option<String>,
    pub dsse_receipt: DsseReceipt,
    pub authority: bool,
    pub findings: Vec<String>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn read_bounded_stdin(limit: usize) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    let mut handle = io::stdin().take((limit as u64) + 1);
    handle
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed reading stdin: {e}"))?;
    if buf.len() > limit {
        return Err(format!("stdin request exceeds limit of {limit} bytes"));
    }
    if buf.is_empty() {
        return Err("stdin request is empty".into());
    }
    Ok(buf)
}

#[allow(clippy::too_many_arguments)]
fn build_dsse_receipt(
    asset_sha256: &str,
    trust_anchors_sha256: &str,
    claim_canonical_sha256: Option<&str>,
    manifest_label: Option<&str>,
    c2pa_standard_validation: &str,
    provenance_verification: &str,
    vector_id: Option<&str>,
    signer: &SidecarSigner,
) -> DsseReceipt {
    let statement = json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {
                "name": vector_id.unwrap_or("c2pa-asset"),
                "digest": { "sha256": asset_sha256 }
            }
        ],
        "predicateType": "https://arkhe.dev/attestations/c2pa-sidecar-verdict/v1",
        "predicate": {
            "profile": PROFILE,
            "c2pa_standard_validation": c2pa_standard_validation,
            "provenance_verification": provenance_verification,
            "claim_canonical_sha256": claim_canonical_sha256,
            "manifest_label": manifest_label,
            "trust_anchors_sha256": trust_anchors_sha256,
            "ocsp_network_disabled": true,
            "authority": false
        }
    });
    let payload_type = "application/vnd.in-toto+json";
    let payload_bytes = serde_json::to_vec(&statement).expect("in-toto statement serializes");
    let pae = dsse_pae(payload_type, &payload_bytes);
    let sig = signer.signing_key.sign(&pae);
    DsseReceipt {
        payload_type: payload_type.into(),
        payload: BASE64.encode(payload_bytes),
        signatures: vec![DsseSignature {
            keyid: signer.key_id.clone(),
            sig: BASE64.encode(sig.to_bytes()),
        }],
    }
}
/// Verifica uma requisição do sidecar C2PA de forma offline.
///
/// Quando `cli_trust_anchors_pem` (`--trust-anchors`) estiver configurado pelo
/// operador, o fornecimento de `req.trust_anchors_pem` no payload stdin é
/// rejeitado explicitamente com erro para evitar sobrescrita das âncoras
/// fixadas pelo operador.
pub fn verify_request(
    req: &SidecarRequest,
    cli_trust_anchors_pem: Option<&str>,
    signer: Option<&SidecarSigner>,
) -> Result<SidecarStandardVerdict, String> {
    let signer = signer.ok_or_else(|| {
        "Ed25519 signing key and key ID are required to emit signed DSSE receipts".to_string()
    })?;
    if signer.key_id.trim().is_empty() || signer.key_id.len() > 256 {
        return Err("sidecar signing key ID must be non-empty and at most 256 bytes".into());
    }
    if req.schema != 1 {
        return Err("sidecar request requires schema 1".into());
    }
    if req.mime_type.trim().is_empty() || req.mime_type.len() > 128 {
        return Err("mime_type must be non-empty and at most 128 bytes".into());
    }
    let trust_pem = match (cli_trust_anchors_pem, req.trust_anchors_pem.as_deref()) {
        (Some(_), Some(_)) => {
            return Err(
                "stdin trust_anchors_pem is forbidden when --trust-anchors is configured by the operator"
                    .into(),
            );
        }
        (Some(cli_pem), None) => cli_pem,
        (None, Some(req_pem)) => req_pem,
        (None, None) => {
            return Err("explicit trust_anchors_pem or --trust-anchors path is required".into());
        }
    };
    if trust_pem.trim().is_empty() || trust_pem.len() > MAX_TRUST_ANCHORS_BYTES {
        return Err("trust_anchors_pem is empty or exceeds size limit".into());
    }
    if !trust_pem.contains("BEGIN CERTIFICATE") {
        return Err("trust_anchors_pem must contain PEM-encoded X.509 certificate(s)".into());
    }

    let asset_bytes = BASE64
        .decode(req.asset_base64.trim())
        .map_err(|e| format!("invalid asset_base64: {e}"))?;
    if asset_bytes.is_empty() || asset_bytes.len() > MAX_ASSET_BYTES {
        return Err(format!(
            "decoded asset must be between 1 and {MAX_ASSET_BYTES} bytes"
        ));
    }

    let asset_sha256 = sha256_hex(&asset_bytes);
    let trust_anchors_sha256 = sha256_hex(trust_pem.as_bytes());
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| format!("system clock before UNIX_EPOCH: {e}"))?
        .as_secs();

    let outcome = verify_c2pa_asset_offline(&asset_bytes, &req.mime_type, trust_pem, now_unix)
        .map_err(|e| format!("invalid offline C2PA verification input: {e}"))?;

    let mut status = outcome.status;
    let mut c2pa_standard_validation = outcome.c2pa_standard_validation;
    let mut provenance_verification = outcome.provenance_verification;
    let mut trust_chain_valid = outcome.trust_chain_valid;
    let mut findings = outcome.findings;
    let claim_canonical_sha256 = outcome.claim_canonical_sha256;

    if let Some(expected) = req.expected_claim_canonical_sha256.as_deref() {
        if claim_canonical_sha256.as_deref() != Some(expected) {
            status = "C2PA_STANDARD_INVALID".into();
            c2pa_standard_validation = "INVALID".into();
            provenance_verification = "FAILED".into();
            trust_chain_valid = false;
            findings.push(
                "verified JUMBF claim digest does not match expected_claim_canonical_sha256".into(),
            );
        }
    }

    let receipt = build_dsse_receipt(
        &asset_sha256,
        &trust_anchors_sha256,
        claim_canonical_sha256.as_deref(),
        outcome.manifest_label.as_deref(),
        &c2pa_standard_validation,
        &provenance_verification,
        req.vector_id.as_deref(),
        signer,
    );

    Ok(SidecarStandardVerdict {
        schema: 1,
        profile: PROFILE.into(),
        status,
        c2pa_standard_validation,
        provenance_verification,
        asset_sha256,
        trust_anchors_sha256,
        claim_canonical_sha256,
        manifest_label: outcome.manifest_label,
        signer_subject: outcome.signer_subject,
        issuer: outcome.issuer,
        signature_algorithm: outcome.signature_algorithm,
        trust_chain_valid,
        ocsp_network_disabled: true,
        vector_id: req.vector_id.clone(),
        dsse_receipt: receipt,
        authority: false,
        findings,
    })
}

struct CliConfig {
    trust_anchors_pem: Option<String>,
    signer: SidecarSigner,
}

fn parse_signing_key_hex(raw_hex: &str) -> Result<SigningKey, String> {
    let bytes = hex::decode(raw_hex.trim())
        .map_err(|e| format!("sidecar signing key must be valid hex: {e}"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "sidecar Ed25519 signing key must be exactly 32 bytes".to_string())?;
    Ok(SigningKey::from_bytes(&arr))
}

fn parse_cli_config(args: &[String]) -> Result<CliConfig, String> {
    let mut i = 1;
    let mut trust_path: Option<PathBuf> = None;
    let mut key_hex: Option<String> = None;
    let mut key_file: Option<PathBuf> = None;
    let mut key_id: Option<String> = None;

    while i < args.len() {
        match args[i].as_str() {
            "--trust-anchors" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| "--trust-anchors requires a file path".to_string())?;
                trust_path = Some(PathBuf::from(value));
            }
            "--signing-key-hex" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| "--signing-key-hex requires a hex value".to_string())?;
                key_hex = Some(value.clone());
            }
            "--signing-key-file" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| "--signing-key-file requires a file path".to_string())?;
                key_file = Some(PathBuf::from(value));
            }
            "--signing-key-id" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| "--signing-key-id requires a key ID".to_string())?;
                key_id = Some(value.clone());
            }
            "--help" | "-h" => {
                println!(
                    "Usage: arkhe-c2pa-sidecar [--trust-anchors <path.pem>] [--signing-key-file <path> | --signing-key-hex <hex>] [--signing-key-id <kid>] < request.json"
                );
                std::process::exit(0);
            }
            other => return Err(format!("unsupported argument: {other}")),
        }
        i += 1;
    }

    let trust_anchors_pem = if let Some(p) = trust_path {
        let bytes = std::fs::read(&p)
            .map_err(|e| format!("failed to read trust anchors file {}: {e}", p.display()))?;
        if bytes.len() > MAX_TRUST_ANCHORS_BYTES {
            return Err("trust anchors file exceeds size limit".into());
        }
        let pem = String::from_utf8(bytes)
            .map_err(|_| "trust anchors file must be valid UTF-8 PEM".to_string())?;
        Some(pem)
    } else {
        None
    };

    let resolved_key_hex = if let Some(h) = key_hex {
        h
    } else if let Some(p) = key_file {
        std::fs::read_to_string(&p)
            .map_err(|e| format!("failed to read signing key file {}: {e}", p.display()))?
    } else if let Ok(h) = std::env::var("ARKHE_C2PA_SIDECAR_SIGNING_KEY_HEX") {
        h
    } else if let Ok(p) = std::env::var("ARKHE_C2PA_SIDECAR_SIGNING_KEY_FILE") {
        std::fs::read_to_string(&p)
            .map_err(|e| format!("failed to read signing key file {p}: {e}"))?
    } else {
        return Err(
            "Ed25519 signing key is required (--signing-key-file, --signing-key-hex, ARKHE_C2PA_SIDECAR_SIGNING_KEY_FILE, or ARKHE_C2PA_SIDECAR_SIGNING_KEY_HEX)"
                .into(),
        );
    };

    let resolved_key_id = key_id
        .or_else(|| std::env::var("ARKHE_C2PA_SIDECAR_KEY_ID").ok())
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            "Ed25519 signing key ID is required (--signing-key-id or ARKHE_C2PA_SIDECAR_KEY_ID)"
                .to_string()
        })?;
    if resolved_key_id.len() > 256 {
        return Err("sidecar signing key ID must be at most 256 bytes".into());
    }

    let signing_key = parse_signing_key_hex(&resolved_key_hex)?;
    Ok(CliConfig {
        trust_anchors_pem,
        signer: SidecarSigner {
            key_id: resolved_key_id,
            signing_key,
        },
    })
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cfg = match parse_cli_config(&args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("arkhe-c2pa-sidecar error: {e}");
            std::process::exit(2);
        }
    };
    let raw = match read_bounded_stdin(MAX_STDIN_BYTES) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("arkhe-c2pa-sidecar error: {e}");
            std::process::exit(2);
        }
    };
    let req: SidecarRequest = match serde_json::from_slice(&raw) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("arkhe-c2pa-sidecar error: malformed request JSON: {e}");
            std::process::exit(2);
        }
    };
    match verify_request(&req, cfg.trust_anchors_pem.as_deref(), Some(&cfg.signer)) {
        Ok(verdict) => {
            let out = serde_json::to_string_pretty(&verdict).expect("verdict serializes");
            if let Err(e) = io::stdout().write_all(out.as_bytes()) {
                eprintln!("arkhe-c2pa-sidecar error: failed writing stdout: {e}");
                std::process::exit(1);
            }
            if verdict.c2pa_standard_validation != "VALID" {
                std::process::exit(1);
            }
        }
        Err(e) => {
            eprintln!("arkhe-c2pa-sidecar error: {e}");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_signer() -> SidecarSigner {
        SidecarSigner {
            key_id: "arkhe-c2pa-sidecar-unit-test".into(),
            signing_key: SigningKey::from_bytes(&[0x42u8; 32]),
        }
    }

    #[test]
    fn stdin_trust_anchors_cannot_override_cli_pinned_anchors() {
        let golden_jpeg = include_bytes!("../tests/fixtures/c2pa_rs_golden_es256.jpg");
        let golden_root_pem = include_str!("../tests/fixtures/c2pa_rs_golden_root.pem");
        let operator_pinned_pem =
            "-----BEGIN CERTIFICATE-----\nT1BFUkFUT1JfUElOTkVEX1JPT1Q=\n-----END CERTIFICATE-----\n";
        let signer = test_signer();

        // 1. Payload stdin tenta injetar a âncora válida para sobrescrever --trust-anchors do operador:
        // deve falhar fechado (Err) mesmo que o PEM do stdin validasse o ativo.
        let override_req = SidecarRequest {
            schema: 1,
            asset_base64: BASE64.encode(golden_jpeg),
            mime_type: "image/jpeg".into(),
            trust_anchors_pem: Some(golden_root_pem.to_string()),
            expected_claim_canonical_sha256: None,
            vector_id: Some("C2PA-OVERRIDE-TEST".into()),
        };
        let err = verify_request(&override_req, Some(operator_pinned_pem), Some(&signer))
            .expect_err(
            "stdin trust_anchors_pem deve ser rejeitado quando --trust-anchors estiver configurado",
        );
        assert!(
            err.contains("--trust-anchors") && err.contains("trust_anchors_pem"),
            "mensagem de erro inesperada: {err}"
        );

        // 2. Mesmo quando idêntico ou vazio, stdin trust_anchors_pem com --trust-anchors deve ser rejeitado.
        let duplicate_req = SidecarRequest {
            schema: 1,
            asset_base64: BASE64.encode(golden_jpeg),
            mime_type: "image/jpeg".into(),
            trust_anchors_pem: Some(golden_root_pem.to_string()),
            expected_claim_canonical_sha256: None,
            vector_id: None,
        };
        assert!(
            verify_request(&duplicate_req, Some(golden_root_pem), Some(&signer)).is_err(),
            "stdin trust_anchors_pem idêntico ao CLI ainda deve ser rejeitado"
        );

        let empty_stdin_anchor_req = SidecarRequest {
            schema: 1,
            asset_base64: BASE64.encode(golden_jpeg),
            mime_type: "image/jpeg".into(),
            trust_anchors_pem: Some(String::new()),
            expected_claim_canonical_sha256: None,
            vector_id: None,
        };
        assert!(
            verify_request(
                &empty_stdin_anchor_req,
                Some(golden_root_pem),
                Some(&signer)
            )
            .is_err(),
            "stdin trust_anchors_pem vazio com --trust-anchors deve ser rejeitado"
        );

        // 3. Sem trust_anchors_pem no stdin, a âncora fixada pelo operador (--trust-anchors) é usada.
        let clean_req = SidecarRequest {
            schema: 1,
            asset_base64: BASE64.encode(golden_jpeg),
            mime_type: "image/jpeg".into(),
            trust_anchors_pem: None,
            expected_claim_canonical_sha256: None,
            vector_id: Some("C2PA-CLI-PINNED".into()),
        };
        let verdict = verify_request(&clean_req, Some(golden_root_pem), Some(&signer))
            .expect("verificação com --trust-anchors sem override no stdin deve suceder");
        assert_eq!(verdict.c2pa_standard_validation, "VALID");
        assert!(verdict.trust_chain_valid);
        assert_eq!(
            verdict.trust_anchors_sha256,
            sha256_hex(golden_root_pem.as_bytes())
        );
    }
}
