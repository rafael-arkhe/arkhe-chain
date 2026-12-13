use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use c2pa::Reader;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{self, Cursor, Read, Write};
use std::path::PathBuf;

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
    #[serde(default)]
    pub trust_anchors_pem: Option<String>,
    #[serde(default)]
    pub expected_claim_canonical_sha256: Option<String>,
    #[serde(default)]
    pub vector_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DsseReceipt {
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    pub payload: String,
    pub signatures: Vec<Value>,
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

fn build_dsse_receipt(
    asset_sha256: &str,
    trust_anchors_sha256: &str,
    manifest_label: Option<&str>,
    c2pa_standard_validation: &str,
    provenance_verification: &str,
    vector_id: Option<&str>,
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
            "manifest_label": manifest_label,
            "trust_anchors_sha256": trust_anchors_sha256,
            "ocsp_network_disabled": true,
            "authority": false
        }
    });
    let payload_bytes = serde_json::to_vec(&statement).expect("in-toto statement serializes");
    DsseReceipt {
        payload_type: "application/vnd.in-toto+json".into(),
        payload: BASE64.encode(payload_bytes),
        signatures: Vec::new(),
    }
}

pub fn verify_request(
    req: &SidecarRequest,
    cli_trust_anchors_pem: Option<&str>,
) -> Result<SidecarStandardVerdict, String> {
    if req.schema != 1 {
        return Err("sidecar request requires schema 1".into());
    }
    if req.mime_type.trim().is_empty() || req.mime_type.len() > 128 {
        return Err("mime_type must be non-empty and at most 128 bytes".into());
    }
    let trust_pem = req
        .trust_anchors_pem
        .as_deref()
        .or(cli_trust_anchors_pem)
        .ok_or_else(|| "explicit trust_anchors_pem or --trust-anchors path is required".to_string())?;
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

    // Configure c2pa-rs strictly offline: disable remote manifest fetch and OCSP,
    // require trust-list validation strictly against caller-supplied trust anchors.
    let settings = json!({
        "verify": {
            "verify_after_reading": true,
            "verify_after_sign": true,
            "verify_trust": true,
            "verify_timestamp_validated": false,
            "ocsp_fetch": false,
            "remote_manifest_fetch": false
        },
        "trust": {
            "trust_anchors": trust_pem,
            "user_anchors": trust_pem,
            "verify_trust_list": true
        }
    });
    let c2pa_settings = c2pa::settings::Settings::from_string(&settings.to_string(), "json")
        .map_err(|e| format!("failed to configure offline c2pa trust settings: {e}"))?;
    let context = c2pa::Context::new()
        .with_settings(c2pa_settings)
        .map_err(|e| format!("failed to configure offline c2pa context: {e}"))?;

    let mut cursor = Cursor::new(&asset_bytes);
    let reader = match Reader::from_context(context).with_stream(&req.mime_type, &mut cursor) {
        Ok(r) => r,
        Err(err) => {
            let receipt = build_dsse_receipt(
                &asset_sha256,
                &trust_anchors_sha256,
                None,
                "INVALID",
                "FAILED",
                req.vector_id.as_deref(),
            );
            return Ok(SidecarStandardVerdict {
                schema: 1,
                profile: PROFILE.into(),
                status: "C2PA_STANDARD_INVALID".into(),
                c2pa_standard_validation: "INVALID".into(),
                provenance_verification: "FAILED".into(),
                asset_sha256,
                trust_anchors_sha256,
                claim_canonical_sha256: req.expected_claim_canonical_sha256.clone(),
                manifest_label: None,
                signer_subject: None,
                issuer: None,
                signature_algorithm: None,
                trust_chain_valid: false,
                ocsp_network_disabled: true,
                vector_id: req.vector_id.clone(),
                dsse_receipt: receipt,
                authority: false,
                findings: vec![format!("c2pa manifest parsing/validation failed: {err}")],
            });
        }
    };

    let manifest_label = reader.active_label().map(|s| s.to_string());
    let active = reader.active_manifest();
    let (signer_subject, issuer, signature_algorithm) = match active.and_then(|m| m.signature_info()) {
        Some(sig) => (
            sig.cert_serial_number.clone(),
            sig.issuer.clone(),
            sig.alg.map(|a| a.to_string()),
        ),
        None => (None, None, None),
    };

    let statuses: Vec<(String, String)> = reader
        .validation_status()
        .unwrap_or(&[])
        .iter()
        .map(|s| {
            (
                s.code().to_string(),
                s.explanation().unwrap_or_default().to_string(),
            )
        })
        .collect();

    let mut findings: Vec<String> = statuses
        .iter()
        .map(|(code, exp)| format!("{code}: {exp}"))
        .collect();

    let untrusted = statuses.iter().any(|(code, _)| {
        code.contains("signingCredential.untrusted")
            || code.contains("signingCredential.expired")
            || code.contains("signingCredential.revoked")
    });
    let has_errors = !statuses.is_empty();

    let (status, c2pa_standard_validation, provenance_verification, trust_chain_valid) =
        if !has_errors && manifest_label.is_some() {
            findings.push(
                "standard C2PA COSE_Sign1, X.509 trust chain, and JUMBF manifest verified offline"
                    .into(),
            );
            (
                "C2PA_STANDARD_VALID".to_string(),
                "VALID".to_string(),
                "VERIFIED".to_string(),
                true,
            )
        } else if untrusted {
            (
                "TRUST_ROOT_REJECTED".to_string(),
                "UNTRUSTED".to_string(),
                "FAILED".to_string(),
                false,
            )
        } else {
            if manifest_label.is_none() {
                findings.push("no active C2PA manifest found in asset".into());
            }
            (
                "C2PA_STANDARD_INVALID".to_string(),
                "INVALID".to_string(),
                "FAILED".to_string(),
                false,
            )
        };

    let receipt = build_dsse_receipt(
        &asset_sha256,
        &trust_anchors_sha256,
        manifest_label.as_deref(),
        &c2pa_standard_validation,
        &provenance_verification,
        req.vector_id.as_deref(),
    );

    Ok(SidecarStandardVerdict {
        schema: 1,
        profile: PROFILE.into(),
        status,
        c2pa_standard_validation,
        provenance_verification,
        asset_sha256,
        trust_anchors_sha256,
        claim_canonical_sha256: req.expected_claim_canonical_sha256.clone(),
        manifest_label,
        signer_subject,
        issuer,
        signature_algorithm,
        trust_chain_valid,
        ocsp_network_disabled: true,
        vector_id: req.vector_id.clone(),
        dsse_receipt: receipt,
        authority: false,
        findings,
    })
}

fn parse_trust_anchors_arg(args: &[String]) -> Result<Option<String>, String> {
    let mut i = 1;
    let mut path: Option<PathBuf> = None;
    while i < args.len() {
        match args[i].as_str() {
            "--trust-anchors" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| "--trust-anchors requires a file path".to_string())?;
                path = Some(PathBuf::from(value));
            }
            "--help" | "-h" => {
                println!(
                    "Usage: arkhe-c2pa-sidecar [--trust-anchors <path.pem>] < request.json"
                );
                std::process::exit(0);
            }
            other => return Err(format!("unsupported argument: {other}")),
        }
        i += 1;
    }
    if let Some(p) = path {
        let bytes = std::fs::read(&p)
            .map_err(|e| format!("failed to read trust anchors file {}: {e}", p.display()))?;
        if bytes.len() > MAX_TRUST_ANCHORS_BYTES {
            return Err("trust anchors file exceeds size limit".into());
        }
        let pem = String::from_utf8(bytes)
            .map_err(|_| "trust anchors file must be valid UTF-8 PEM".to_string())?;
        Ok(Some(pem))
    } else {
        Ok(None)
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cli_pem = match parse_trust_anchors_arg(&args) {
        Ok(p) => p,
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
    match verify_request(&req, cli_pem.as_deref()) {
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
