use arkhe_verify_core::c2pa::jumbf::verify_c2pa_asset_offline;
use arkhe_verify_core::c2pa::signature::DsseReceipt;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use ed25519_dalek::SigningKey;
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
    _signer: Option<&SidecarSigner>,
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
    signer: Option<&SidecarSigner>,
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
        .ok_or_else(|| {
            "explicit trust_anchors_pem or --trust-anchors path is required".to_string()
        })?;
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

    let receipt = build_dsse_receipt(
        &asset_sha256,
        &trust_anchors_sha256,
        outcome.claim_canonical_sha256.as_deref(),
        outcome.manifest_label.as_deref(),
        &outcome.c2pa_standard_validation,
        &outcome.provenance_verification,
        req.vector_id.as_deref(),
        signer,
    );

    Ok(SidecarStandardVerdict {
        schema: 1,
        profile: PROFILE.into(),
        status: outcome.status,
        c2pa_standard_validation: outcome.c2pa_standard_validation,
        provenance_verification: outcome.provenance_verification,
        asset_sha256,
        trust_anchors_sha256,
        claim_canonical_sha256: outcome.claim_canonical_sha256,
        manifest_label: outcome.manifest_label,
        signer_subject: outcome.signer_subject,
        issuer: outcome.issuer,
        signature_algorithm: outcome.signature_algorithm,
        trust_chain_valid: outcome.trust_chain_valid,
        ocsp_network_disabled: true,
        vector_id: req.vector_id.clone(),
        dsse_receipt: receipt,
        authority: false,
        findings: outcome.findings,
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
                println!("Usage: arkhe-c2pa-sidecar [--trust-anchors <path.pem>] < request.json");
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
    match verify_request(&req, cli_pem.as_deref(), None) {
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
