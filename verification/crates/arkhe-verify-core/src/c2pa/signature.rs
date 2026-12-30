use crate::c2pa::claim::canonicalize_claim_v2;
#[cfg(feature = "c2pa-standard")]
use crate::c2pa::cose::{
    cose_sig_structure, parse_cose_sign1, verify_cose_and_x509, AnchorCert, MAX_CERT_DER_BYTES,
    MAX_COSE_BYTES, MAX_TRUST_ANCHORS,
};
use crate::cbor::canonical::encode_json;
use crate::error::VerifyError;
use crate::hash::blake3_256;
#[cfg(feature = "c2pa-standard")]
use der::Decode;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
#[cfg(feature = "c2pa-standard")]
use x509_cert::Certificate;

pub const PROFILE: &str = "arkhe-c2pa-claim-signature-v1";
pub const SIDECAR_PROFILE: &str = "arkhe-c2pa-sidecar-standard-v1";
pub const STANDARD_PROFILE: &str = "c2pa-cose-sign1-x509-v1";
pub const DOMAIN: &[u8] = b"AKG:C2PA-CLAIM-SIG:v1\0";
pub const MAX_STANDARD_INPUT_BYTES: usize = 256 * 1024;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StandardEnvelope {
    pub schema: u32,
    pub profile: String,
    pub claim: Value,
    pub cose_sign1_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct X509TrustAnchor {
    pub anchor_id: String,
    pub issuer_label: String,
    pub cert_der_hex: String,
    pub status: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StandardTrustRoots {
    pub schema: u32,
    pub profile: String,
    pub evaluation_time_unix: u64,
    pub anchors: Vec<X509TrustAnchor>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signer {
    pub kid: String,
    pub issuer: String,
    pub alg: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub schema: u32,
    pub profile: String,
    pub claim: Value,
    pub signer: Signer,
    pub signature_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustRoot {
    pub kid: String,
    pub issuer: String,
    pub public_key_hex: String,
    pub status: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustRoots {
    pub schema: u32,
    pub profile: String,
    pub roots: Vec<TrustRoot>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SignatureVerification {
    pub schema: u32,
    pub profile: String,
    pub status: String,
    pub signature_verified: bool,
    pub signer_kid: Option<String>,
    pub signer_issuer: Option<String>,
    pub trust_root_status: String,
    pub claim_canonical_sha256: Option<String>,
    pub signed_payload_sha256: Option<String>,
    pub provenance_verification: String,
    pub c2pa_standard_validation: String,
    pub authority: bool,
    pub findings: Vec<String>,
}

fn parse_strict_json<T: serde::de::DeserializeOwned>(
    input: &str,
    label: &str,
) -> Result<T, VerifyError> {
    let raw = crate::parse_json_str_no_duplicate_keys(input)
        .map_err(|e| VerifyError::InvalidInput(format!("{label}: {e}")))?;
    serde_json::from_value(raw).map_err(|_| VerifyError::InvalidInput(label.into()))
}

fn parse_key(text: &str) -> Result<VerifyingKey, VerifyError> {
    let bytes = hex::decode(text)
        .map_err(|_| VerifyError::InvalidInput("trust root public key is not hex".into()))?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| VerifyError::InvalidInput("trust root public key must be 32 bytes".into()))?;
    VerifyingKey::from_bytes(&bytes)
        .map_err(|_| VerifyError::InvalidInput("trust root public key is invalid".into()))
}

pub fn signing_payload(
    claim: &Value,
    kid: &str,
    issuer: &str,
    alg: &str,
) -> Result<Vec<u8>, VerifyError> {
    if kid.is_empty() || issuer.is_empty() || kid.len() > 256 || issuer.len() > 256 {
        return Err(VerifyError::InvalidInput(
            "signer kid/issuer must be non-empty and at most 256 bytes".into(),
        ));
    }
    let canonical = canonicalize_claim_v2(claim)?;
    let digest = hex::encode(blake3_256(&canonical));
    let message = json!({
        "profile": PROFILE,
        "kid": kid,
        "issuer": issuer,
        "alg": alg,
        "claim_sha256": digest,
    });
    let encoded = encode_json(&message)?;
    let mut payload = Vec::with_capacity(DOMAIN.len() + encoded.len());
    payload.extend_from_slice(DOMAIN);
    payload.extend_from_slice(&encoded);
    Ok(payload)
}

fn rejected(
    status: &str,
    trust_root_status: &str,
    envelope: Option<&Envelope>,
    claim_digest: Option<String>,
    payload_digest: Option<String>,
    findings: Vec<String>,
) -> SignatureVerification {
    SignatureVerification {
        schema: 1,
        profile: PROFILE.into(),
        status: status.into(),
        signature_verified: false,
        signer_kid: envelope.map(|e| e.signer.kid.clone()),
        signer_issuer: envelope.map(|e| e.signer.issuer.clone()),
        trust_root_status: trust_root_status.into(),
        claim_canonical_sha256: claim_digest,
        signed_payload_sha256: payload_digest,
        provenance_verification: "NOT_PERFORMED".into(),
        c2pa_standard_validation: "NOT_PERFORMED".into(),
        authority: false,
        findings,
    }
}

/// Offline, deterministic verification of a standard C2PA COSE_Sign1 signature and
/// X.509 certificate chain against caller-supplied trust anchors.
/// Grants no execution authority (`authority: false` always).
#[cfg(feature = "c2pa-standard")]
pub fn verify_standard(
    envelope_json: &str,
    trust_roots_json: &str,
) -> Result<SignatureVerification, VerifyError> {
    if envelope_json.len() > MAX_STANDARD_INPUT_BYTES
        || trust_roots_json.len() > MAX_STANDARD_INPUT_BYTES
    {
        return Err(VerifyError::InvalidInput(
            "standard C2PA input exceeds maximum size limit".into(),
        ));
    }
    let raw = crate::parse_json_str_no_duplicate_keys(envelope_json).map_err(|e| {
        VerifyError::InvalidInput(format!("standard C2PA envelope is malformed: {e}"))
    })?;
    verify_standard_parsed(raw, trust_roots_json)
}

#[cfg(feature = "c2pa-standard")]
fn verify_standard_parsed(
    raw_envelope: Value,
    trust_roots_json: &str,
) -> Result<SignatureVerification, VerifyError> {
    let envelope: StandardEnvelope = serde_json::from_value(raw_envelope)
        .map_err(|_| VerifyError::InvalidInput("standard C2PA envelope is malformed".into()))?;
    let roots: StandardTrustRoots =
        parse_strict_json(trust_roots_json, "standard C2PA trust roots are malformed")?;

    if envelope.schema != 1 || roots.schema != 1 {
        return Err(VerifyError::InvalidInput(
            "standard C2PA envelope and trust roots require schema 1".into(),
        ));
    }
    if envelope.profile != STANDARD_PROFILE || roots.profile != STANDARD_PROFILE {
        return Err(VerifyError::Unsupported(format!(
            "standard C2PA profile must be {STANDARD_PROFILE}"
        )));
    }
    if roots.anchors.is_empty() || roots.anchors.len() > MAX_TRUST_ANCHORS {
        return Err(VerifyError::InvalidInput(
            "standard C2PA trust roots must contain between 1 and 64 anchors".into(),
        ));
    }

    let mut seen = std::collections::BTreeSet::new();
    let mut anchors = Vec::with_capacity(roots.anchors.len());
    for anchor in &roots.anchors {
        if anchor.anchor_id.is_empty() || anchor.issuer_label.is_empty() {
            return Err(VerifyError::InvalidInput(
                "trust anchor anchor_id and issuer_label must be non-empty".into(),
            ));
        }
        if !seen.insert(anchor.anchor_id.clone()) {
            return Err(VerifyError::InvalidInput(
                "trust roots contain a duplicate anchor_id".into(),
            ));
        }
        let der_bytes = hex::decode(&anchor.cert_der_hex).map_err(|_| {
            VerifyError::InvalidInput("trust anchor cert_der_hex is not hex".into())
        })?;
        if der_bytes.is_empty() || der_bytes.len() > MAX_CERT_DER_BYTES {
            return Err(VerifyError::InvalidInput(
                "trust anchor certificate DER is empty or exceeds size limit".into(),
            ));
        }
        let cert = Certificate::from_der(&der_bytes).map_err(|_| {
            VerifyError::InvalidInput("trust anchor certificate is malformed DER".into())
        })?;
        anchors.push(AnchorCert {
            anchor_id: anchor.anchor_id.clone(),
            issuer_label: anchor.issuer_label.clone(),
            status: anchor.status.clone(),
            cert,
        });
    }

    let canonical = canonicalize_claim_v2(&envelope.claim)?;
    let claim_digest = hex::encode(Sha256::digest(&canonical));

    let cose_bytes = hex::decode(&envelope.cose_sign1_hex)
        .map_err(|_| VerifyError::InvalidInput("cose_sign1_hex is not valid hex".into()))?;
    if cose_bytes.is_empty() || cose_bytes.len() > MAX_COSE_BYTES {
        return Err(VerifyError::InvalidInput(
            "COSE_Sign1 bytes are empty or exceed size limit".into(),
        ));
    }
    let parsed = parse_cose_sign1(&cose_bytes)?;
    let sig_structure = cose_sig_structure(&parsed.protected_raw, &canonical);
    let payload_digest = hex::encode(Sha256::digest(&sig_structure));

    let outcome = verify_cose_and_x509(&parsed, &canonical, &anchors, roots.evaluation_time_unix)?;
    Ok(SignatureVerification {
        schema: 1,
        profile: STANDARD_PROFILE.into(),
        status: outcome.status,
        signature_verified: outcome.signature_verified,
        signer_kid: outcome.signer_subject,
        signer_issuer: outcome.signer_issuer,
        trust_root_status: outcome.trust_root_status,
        claim_canonical_sha256: Some(claim_digest),
        signed_payload_sha256: Some(payload_digest),
        provenance_verification: outcome.provenance_verification,
        c2pa_standard_validation: outcome.c2pa_standard_validation,
        authority: false,
        findings: outcome.findings,
    })
}

pub fn verify(
    envelope_json: &str,
    trust_roots_json: &str,
) -> Result<SignatureVerification, VerifyError> {
    if envelope_json.len() > MAX_STANDARD_INPUT_BYTES
        || trust_roots_json.len() > MAX_STANDARD_INPUT_BYTES
    {
        return Err(VerifyError::InvalidInput(
            "signature verification input exceeds maximum size limit".into(),
        ));
    }
    let raw = crate::parse_json_str_no_duplicate_keys(envelope_json)
        .map_err(|e| VerifyError::InvalidInput(format!("signature envelope is malformed: {e}")))?;
    if raw.get("profile").and_then(Value::as_str) == Some(STANDARD_PROFILE) {
        #[cfg(feature = "c2pa-standard")]
        {
            return verify_standard_parsed(raw, trust_roots_json);
        }
        #[cfg(not(feature = "c2pa-standard"))]
        {
            return Err(VerifyError::Unsupported(format!(
                "standard C2PA profile {STANDARD_PROFILE} requires the c2pa-standard feature"
            )));
        }
    }

    let envelope: Envelope = serde_json::from_value(raw)
        .map_err(|_| VerifyError::InvalidInput("signature envelope is malformed".into()))?;
    let roots: TrustRoots = parse_strict_json(trust_roots_json, "trust roots are malformed")?;

    if envelope.schema != 1 || roots.schema != 1 {
        return Err(VerifyError::InvalidInput(
            "signature envelope and trust roots require schema 1".into(),
        ));
    }
    if envelope.profile != PROFILE || roots.profile != PROFILE {
        return Err(VerifyError::Unsupported(format!(
            "signature profile must be {PROFILE}"
        )));
    }

    let canonical = canonicalize_claim_v2(&envelope.claim)?;
    let claim_digest = hex::encode(blake3_256(&canonical));
    let payload = signing_payload(
        &envelope.claim,
        &envelope.signer.kid,
        &envelope.signer.issuer,
        &envelope.signer.alg,
    )?;
    let payload_digest = hex::encode(blake3_256(&payload));

    if envelope.signer.alg != "Ed25519" {
        return Ok(rejected(
            "SIGNATURE_UNSUPPORTED",
            "NOT_EVALUATED",
            Some(&envelope),
            Some(claim_digest),
            Some(payload_digest),
            vec!["only the Ed25519 signature algorithm is implemented".into()],
        ));
    }

    let mut seen = std::collections::BTreeSet::new();
    for root in &roots.roots {
        if !seen.insert((root.kid.clone(), root.issuer.clone())) {
            return Err(VerifyError::InvalidInput(
                "trust roots contain a duplicate kid/issuer".into(),
            ));
        }
        if root.issuer.is_empty() || root.kid.is_empty() {
            return Err(VerifyError::InvalidInput(
                "trust root kid/issuer must be non-empty".into(),
            ));
        }
    }

    let root = roots
        .roots
        .iter()
        .find(|root| root.kid == envelope.signer.kid && root.issuer == envelope.signer.issuer);
    let Some(root) = root else {
        return Ok(rejected(
            "TRUST_ROOT_REJECTED",
            "MISSING",
            Some(&envelope),
            Some(claim_digest),
            Some(payload_digest),
            vec!["signer is not present in the supplied trust roots".into()],
        ));
    };
    if root.status != "active" {
        return Ok(rejected(
            "TRUST_ROOT_REJECTED",
            "REVOKED",
            Some(&envelope),
            Some(claim_digest),
            Some(payload_digest),
            vec![format!("trust root status is {}", root.status)],
        ));
    }

    let key = parse_key(&root.public_key_hex)?;
    let signature_bytes = hex::decode(&envelope.signature_hex)
        .map_err(|_| VerifyError::InvalidInput("signature is not hex".into()))?;
    let signature_bytes: [u8; 64] = signature_bytes
        .try_into()
        .map_err(|_| VerifyError::InvalidInput("signature must be 64 bytes".into()))?;
    let signature = Signature::from_bytes(&signature_bytes);

    if key.verify_strict(&payload, &signature).is_err() {
        return Ok(rejected(
            "SIGNATURE_INVALID",
            "ACTIVE",
            Some(&envelope),
            Some(claim_digest),
            Some(payload_digest),
            vec!["Ed25519 signature does not verify over the Arkhe signing payload".into()],
        ));
    }

    Ok(SignatureVerification {
        schema: 1,
        profile: PROFILE.into(),
        status: "SIGNATURE_VALID".into(),
        signature_verified: true,
        signer_kid: Some(envelope.signer.kid),
        signer_issuer: Some(envelope.signer.issuer),
        trust_root_status: "ACTIVE".into(),
        claim_canonical_sha256: Some(claim_digest),
        signed_payload_sha256: Some(payload_digest),
        provenance_verification: "NOT_PERFORMED".into(),
        c2pa_standard_validation: "NOT_PERFORMED".into(),
        authority: false,
        findings: vec![
            "local-only Arkhe Ed25519 profile: signature verified against a pinned Ed25519 trust root"
                .into(),
            "standard C2PA/COSE/X.509 validation was not performed locally; call verify_with_c2pa_asset for in-process standard validation"
                .into(),
            "trust root authenticity, revocation freshness and signer intent remain host obligations"
                .into(),
        ],
    })
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn envelope_claim_canonical_sha256(
    base: &SignatureVerification,
    envelope_json: &str,
) -> Result<String, VerifyError> {
    if base.profile == STANDARD_PROFILE {
        base.claim_canonical_sha256.clone().ok_or_else(|| {
            VerifyError::InvalidInput("verified standard envelope missing claim digest".into())
        })
    } else {
        let envelope: Envelope =
            parse_strict_json(envelope_json, "signature envelope is malformed")?;
        let canonical = canonicalize_claim_v2(&envelope.claim)?;
        Ok(hex::encode(Sha256::digest(&canonical)))
    }
}

/// Ed25519 signature entry inside a DSSE envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DsseSignature {
    pub keyid: String,
    pub sig: String,
}

/// Dead Simple Signing Envelope (DSSE) receipt emitted by `arkhe-c2pa-sidecar`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DsseReceipt {
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    pub payload: String,
    pub signatures: Vec<DsseSignature>,
}

/// Computes the DSSEv1 Pre-Authentication Encoding (PAE) for a payload type and raw payload bytes.
pub fn dsse_pae(payload_type: &str, payload_bytes: &[u8]) -> Vec<u8> {
    let header = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload_bytes.len()
    );
    let mut out = Vec::with_capacity(header.len() + payload_bytes.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(payload_bytes);
    out
}

/// Structured verdict produced offline by the standalone `arkhe-c2pa-sidecar` binary.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarStandardVerdict {
    pub schema: u32,
    pub profile: String,
    pub status: String,
    pub c2pa_standard_validation: String,
    pub provenance_verification: String,
    pub asset_sha256: String,
    pub trust_anchors_sha256: String,
    #[serde(default)]
    pub claim_canonical_sha256: Option<String>,
    #[serde(default)]
    pub manifest_label: Option<String>,
    #[serde(default)]
    pub signer_subject: Option<String>,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub signature_algorithm: Option<String>,
    pub trust_chain_valid: bool,
    pub ocsp_network_disabled: bool,
    #[serde(default)]
    pub vector_id: Option<String>,
    #[serde(default)]
    pub dsse_receipt: Option<DsseReceipt>,
    pub authority: bool,
    #[serde(default)]
    pub findings: Vec<String>,
}

const IN_TOTO_STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
const IN_TOTO_DSSE_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
const SIDECAR_PREDICATE_TYPE: &str = "https://arkhe.dev/attestations/c2pa-sidecar-verdict/v1";
const MAX_DSSE_SIGNATURES: usize = 8;

fn decode_base64_standard(input: &str) -> Result<Vec<u8>, VerifyError> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err(VerifyError::InvalidInput(
            "DSSE base64 input has invalid length".into(),
        ));
    }
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let mut i = 0;
    while i < bytes.len() {
        let mut vals = [0u8; 4];
        let mut pad = 0usize;
        for j in 0..4 {
            let b = bytes[i + j];
            if b == b'=' {
                if j < 2 || i + 4 != bytes.len() {
                    return Err(VerifyError::InvalidInput(
                        "DSSE base64 input has misplaced padding".into(),
                    ));
                }
                pad += 1;
                vals[j] = 0;
            } else {
                if pad > 0 {
                    return Err(VerifyError::InvalidInput(
                        "DSSE base64 input has non-padding after '='".into(),
                    ));
                }
                vals[j] = match b {
                    b'A'..=b'Z' => b - b'A',
                    b'a'..=b'z' => b - b'a' + 26,
                    b'0'..=b'9' => b - b'0' + 52,
                    b'+' => 62,
                    b'/' => 63,
                    _ => {
                        return Err(VerifyError::InvalidInput(
                            "DSSE base64 input contains invalid character".into(),
                        ));
                    }
                };
            }
        }
        if pad > 2 {
            return Err(VerifyError::InvalidInput(
                "DSSE base64 input has excessive padding".into(),
            ));
        }
        // Reject non-canonical trailing bits
        if (pad == 1 && (vals[2] & 0x03) != 0) || (pad == 2 && (vals[1] & 0x0f) != 0) {
            return Err(VerifyError::InvalidInput(
                "DSSE base64 input has non-zero trailing bits".into(),
            ));
        }
        let n = ((vals[0] as u32) << 18)
            | ((vals[1] as u32) << 12)
            | ((vals[2] as u32) << 6)
            | (vals[3] as u32);
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if pad == 0 {
            out.push((n & 0xff) as u8);
        }
        i += 4;
    }
    Ok(out)
}

fn verify_sidecar_dsse_receipt(
    sidecar: &SidecarStandardVerdict,
    sidecar_claim_sha: &str,
    raw_sidecar_roots: &str,
) -> Result<(), VerifyError> {
    if raw_sidecar_roots.len() > MAX_STANDARD_INPUT_BYTES {
        return Err(VerifyError::InvalidInput(
            "sidecar trust roots exceed maximum size limit".into(),
        ));
    }
    let sidecar_roots: TrustRoots =
        parse_strict_json(raw_sidecar_roots, "sidecar trust roots are malformed")?;
    if sidecar_roots.schema != 1 {
        return Err(VerifyError::InvalidInput(
            "sidecar trust roots require schema 1".into(),
        ));
    }
    if sidecar_roots.profile != SIDECAR_PROFILE {
        return Err(VerifyError::Unsupported(format!(
            "sidecar trust roots profile must be {SIDECAR_PROFILE}"
        )));
    }
    if sidecar_roots.roots.is_empty() {
        return Err(VerifyError::InvalidInput(
            "sidecar trust roots must contain at least one root".into(),
        ));
    }
    let mut seen_kids = std::collections::BTreeSet::new();
    for root in &sidecar_roots.roots {
        if root.kid.is_empty() || root.issuer.is_empty() {
            return Err(VerifyError::InvalidInput(
                "sidecar trust root kid/issuer must be non-empty".into(),
            ));
        }
        if !seen_kids.insert(root.kid.clone()) {
            return Err(VerifyError::InvalidInput(
                "sidecar trust roots contain a duplicate kid".into(),
            ));
        }
    }

    let receipt = sidecar.dsse_receipt.as_ref().ok_or_else(|| {
        VerifyError::InvalidInput("sidecar verdict missing required dsse_receipt".into())
    })?;
    if receipt.payload_type != IN_TOTO_DSSE_PAYLOAD_TYPE {
        return Err(VerifyError::InvalidInput(format!(
            "DSSE receipt payloadType must be {IN_TOTO_DSSE_PAYLOAD_TYPE}"
        )));
    }
    if receipt.signatures.is_empty() || receipt.signatures.len() > MAX_DSSE_SIGNATURES {
        return Err(VerifyError::InvalidInput(
            "DSSE receipt must contain between 1 and 8 signatures".into(),
        ));
    }

    let payload_bytes = decode_base64_standard(&receipt.payload)?;
    let pae = dsse_pae(&receipt.payload_type, &payload_bytes);

    let mut verified_any = false;
    for dsse_sig in &receipt.signatures {
        if dsse_sig.keyid.is_empty() {
            continue;
        }
        let Some(root) = sidecar_roots.roots.iter().find(|r| r.kid == dsse_sig.keyid) else {
            continue;
        };
        if root.status != "active" {
            return Err(VerifyError::InvalidInput(format!(
                "sidecar DSSE signing key {} has non-active status {}",
                root.kid, root.status
            )));
        }
        let key = parse_key(&root.public_key_hex)?;
        let sig_bytes = decode_base64_standard(&dsse_sig.sig)?;
        let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
            VerifyError::InvalidInput("DSSE Ed25519 signature must be 64 bytes".into())
        })?;
        let signature = Signature::from_bytes(&sig_arr);
        if key.verify_strict(&pae, &signature).is_ok() {
            verified_any = true;
            break;
        }
    }
    if !verified_any {
        return Err(VerifyError::InvalidInput(
            "DSSE receipt signature failed verification against trusted sidecar keys".into(),
        ));
    }

    let statement: Value =
        crate::parse_json_value_no_duplicate_keys(&payload_bytes).map_err(|e| {
            VerifyError::InvalidInput(format!("DSSE receipt payload is not valid JSON: {e}"))
        })?;
    if statement.get("_type").and_then(Value::as_str) != Some(IN_TOTO_STATEMENT_TYPE) {
        return Err(VerifyError::InvalidInput(
            "DSSE statement _type must be in-toto Statement v1".into(),
        ));
    }
    if statement.get("predicateType").and_then(Value::as_str) != Some(SIDECAR_PREDICATE_TYPE) {
        return Err(VerifyError::InvalidInput(
            "DSSE statement predicateType is unsupported".into(),
        ));
    }
    let subject_sha = statement
        .get("subject")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|s| s.get("digest"))
        .and_then(|d| d.get("sha256"))
        .and_then(Value::as_str);
    if subject_sha != Some(sidecar.asset_sha256.as_str()) {
        return Err(VerifyError::InvalidInput(
            "DSSE statement subject sha256 does not match sidecar asset_sha256".into(),
        ));
    }

    let predicate = statement.get("predicate").ok_or_else(|| {
        VerifyError::InvalidInput("DSSE statement missing predicate object".into())
    })?;
    if predicate.get("profile").and_then(Value::as_str) != Some(SIDECAR_PROFILE) {
        return Err(VerifyError::InvalidInput(
            "DSSE statement predicate profile mismatch".into(),
        ));
    }
    if predicate
        .get("c2pa_standard_validation")
        .and_then(Value::as_str)
        != Some(sidecar.c2pa_standard_validation.as_str())
    {
        return Err(VerifyError::InvalidInput(
            "DSSE statement c2pa_standard_validation does not match sidecar verdict".into(),
        ));
    }
    if predicate
        .get("provenance_verification")
        .and_then(Value::as_str)
        != Some(sidecar.provenance_verification.as_str())
    {
        return Err(VerifyError::InvalidInput(
            "DSSE statement provenance_verification does not match sidecar verdict".into(),
        ));
    }
    if predicate
        .get("claim_canonical_sha256")
        .and_then(Value::as_str)
        != Some(sidecar_claim_sha)
    {
        return Err(VerifyError::InvalidInput(
            "DSSE statement claim_canonical_sha256 does not match sidecar verdict".into(),
        ));
    }
    if predicate
        .get("trust_anchors_sha256")
        .and_then(Value::as_str)
        != Some(sidecar.trust_anchors_sha256.as_str())
    {
        return Err(VerifyError::InvalidInput(
            "DSSE statement trust_anchors_sha256 does not match sidecar verdict".into(),
        ));
    }
    if predicate
        .get("ocsp_network_disabled")
        .and_then(Value::as_bool)
        != Some(true)
    {
        return Err(VerifyError::InvalidInput(
            "DSSE statement must confirm ocsp_network_disabled: true".into(),
        ));
    }
    if predicate.get("authority").and_then(Value::as_bool) != Some(false) {
        return Err(VerifyError::InvalidInput(
            "DSSE statement must confirm authority: false".into(),
        ));
    }

    Ok(())
}

/// Verify an Arkhe Ed25519 claim envelope and optionally bind a standard C2PA
/// COSE_Sign1/X.509/JUMBF verdict produced offline by the `arkhe-c2pa-sidecar` binary.
/// When `sidecar_verdict_json` is `None`, returns the local-only Ed25519 verdict.
pub fn verify_with_sidecar_verdict(
    envelope_json: &str,
    trust_roots_json: &str,
    sidecar_verdict_json: Option<&str>,
    sidecar_trust_roots_json: Option<&str>,
) -> Result<SignatureVerification, VerifyError> {
    let mut base = verify(envelope_json, trust_roots_json)?;
    let Some(raw_sidecar) = sidecar_verdict_json else {
        return Ok(base);
    };
    if raw_sidecar.len() > MAX_STANDARD_INPUT_BYTES {
        return Err(VerifyError::InvalidInput(
            "sidecar verdict exceeds maximum size limit".into(),
        ));
    }
    let raw_sidecar_roots = sidecar_trust_roots_json.ok_or_else(|| {
        VerifyError::InvalidInput(
            "sidecar_trust_roots_json is required when verifying a sidecar verdict".into(),
        )
    })?;
    let sidecar: SidecarStandardVerdict =
        parse_strict_json(raw_sidecar, "sidecar standard verdict is malformed")?;
    if sidecar.schema != 1 {
        return Err(VerifyError::InvalidInput(
            "sidecar verdict requires schema 1".into(),
        ));
    }
    if sidecar.profile != SIDECAR_PROFILE {
        return Err(VerifyError::Unsupported(format!(
            "sidecar verdict profile must be {SIDECAR_PROFILE}"
        )));
    }
    if !sidecar.ocsp_network_disabled {
        return Err(VerifyError::InvalidInput(
            "sidecar verdict must confirm offline execution with OCSP/network disabled".into(),
        ));
    }
    if sidecar.authority {
        return Err(VerifyError::InvalidInput(
            "sidecar verdict must not claim execution authority".into(),
        ));
    }
    if sidecar.asset_sha256.trim().is_empty() || sidecar.trust_anchors_sha256.trim().is_empty() {
        return Err(VerifyError::InvalidInput(
            "sidecar verdict must include non-empty asset_sha256 and trust_anchors_sha256".into(),
        ));
    }
    if !matches!(
        sidecar.c2pa_standard_validation.as_str(),
        "VALID" | "INVALID" | "UNTRUSTED"
    ) {
        return Err(VerifyError::InvalidInput(
            "sidecar c2pa_standard_validation must be VALID, INVALID or UNTRUSTED".into(),
        ));
    }

    let sidecar_claim_sha = sidecar
        .claim_canonical_sha256
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            VerifyError::InvalidInput(
                "sidecar verdict missing required non-empty claim_canonical_sha256".into(),
            )
        })?;
    let local_claim_sha = envelope_claim_canonical_sha256(&base, envelope_json)?;
    if !ct_eq_bytes(sidecar_claim_sha.as_bytes(), local_claim_sha.as_bytes()) {
        return Err(VerifyError::InvalidInput(
            "sidecar verdict claim_canonical_sha256 does not match verified claim".into(),
        ));
    }

    verify_sidecar_dsse_receipt(&sidecar, sidecar_claim_sha, raw_sidecar_roots)?;

    base.c2pa_standard_validation = sidecar.c2pa_standard_validation.clone();
    base.provenance_verification = sidecar.provenance_verification.clone();
    base.authority = false;

    if sidecar.c2pa_standard_validation != "VALID" || !sidecar.trust_chain_valid {
        base.signature_verified = false;
        base.status = if sidecar.c2pa_standard_validation == "UNTRUSTED" {
            "TRUST_ROOT_REJECTED".into()
        } else {
            "C2PA_STANDARD_INVALID".into()
        };
    }
    base.findings.extend(sidecar.findings);
    Ok(base)
}

/// Verifica um envelope de claim Arkhe e vincula em processo um ativo de mídia
/// C2PA/JUMBF validado offline contra âncoras X.509 PEM explícitas.
///
/// Falha de forma fechada (`fail-closed`) caso o resumo do claim JUMBF verificado
/// não corresponda ao resumo canônico do claim do envelope. Nunca concede
/// autoridade de execução (`authority: false`) nem realiza chamadas de rede.
#[cfg(feature = "c2pa-standard")]
pub fn verify_with_c2pa_asset(
    envelope_json: &str,
    trust_roots_json: &str,
    asset_bytes: &[u8],
    mime_type: &str,
    trust_anchors_pem: &str,
    evaluation_time_unix: u64,
) -> Result<SignatureVerification, VerifyError> {
    let mut base = verify(envelope_json, trust_roots_json)?;
    if !base.signature_verified {
        return Ok(base);
    }

    let envelope_claim_sha256 = envelope_claim_canonical_sha256(&base, envelope_json)?;

    let asset = crate::c2pa::jumbf::verify_c2pa_asset_offline(
        asset_bytes,
        mime_type,
        trust_anchors_pem,
        evaluation_time_unix,
    )?;

    base.c2pa_standard_validation = asset.c2pa_standard_validation.clone();
    base.provenance_verification = asset.provenance_verification.clone();
    base.authority = false;
    base.findings.extend(asset.findings);

    if asset.c2pa_standard_validation != "VALID" || !asset.trust_chain_valid {
        base.signature_verified = false;
        base.status = if asset.c2pa_standard_validation == "UNTRUSTED" {
            "TRUST_ROOT_REJECTED".into()
        } else {
            "C2PA_STANDARD_INVALID".into()
        };
        return Ok(base);
    }

    let Some(asset_claim_sha256) = asset.claim_canonical_sha256.as_deref() else {
        return Err(VerifyError::InvalidInput(
            "verified C2PA asset missing JUMBF claim digest".into(),
        ));
    };
    if !ct_eq_bytes(
        asset_claim_sha256.as_bytes(),
        envelope_claim_sha256.as_bytes(),
    ) {
        return Err(VerifyError::InvalidInput(
            "C2PA asset JUMBF claim digest does not match verified envelope claim".into(),
        ));
    }

    Ok(base)
}

#[cfg(all(test, not(feature = "c2pa-standard")))]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey};

    #[test]
    fn standard_profile_rejected_without_c2pa_standard_feature() {
        let envelope = json!({
            "schema": 1,
            "profile": STANDARD_PROFILE,
            "claim": { "dc:title": "demo" },
            "cose_sign1_hex": "00"
        })
        .to_string();
        let err =
            verify(&envelope, "{}").expect_err("must reject standard profile without feature");
        assert!(matches!(err, VerifyError::Unsupported(_)), "got {err:?}");
    }

    #[test]
    fn wasm_verifier_verifies_sidecar_dsse_without_c2pa_standard_feature() {
        let claim = json!({
            "instanceID": "urn:arkhe:wasm-test",
            "claim_generator_info": [{"name": "Arkhe", "version": "1.0"}],
            "signature": "self#jumbf=c2pa.signature",
            "created_assertions": []
        });
        let env_key = SigningKey::from_bytes(&[0x11u8; 32]);
        let payload = signing_payload(&claim, "env-1", "arkhe.test", "Ed25519").unwrap();
        let env_json = json!({
            "schema": 1,
            "profile": PROFILE,
            "claim": claim,
            "signer": {"kid": "env-1", "issuer": "arkhe.test", "alg": "Ed25519"},
            "signature_hex": hex::encode(env_key.sign(&payload).to_bytes()),
        })
        .to_string();
        let env_roots = serde_json::to_string(&TrustRoots {
            schema: 1,
            profile: PROFILE.into(),
            roots: vec![TrustRoot {
                kid: "env-1".into(),
                issuer: "arkhe.test".into(),
                public_key_hex: hex::encode(env_key.verifying_key().to_bytes()),
                status: "active".into(),
            }],
        })
        .unwrap();

        let _base = verify(&env_json, &env_roots).unwrap();
        let canonical = canonicalize_claim_v2(&claim).unwrap();
        let claim_sha = hex::encode(Sha256::digest(&canonical));

        let sidecar_key = SigningKey::from_bytes(&[0x22u8; 32]);
        let sidecar_roots = serde_json::to_string(&TrustRoots {
            schema: 1,
            profile: SIDECAR_PROFILE.into(),
            roots: vec![TrustRoot {
                kid: "sidecar-1".into(),
                issuer: "arkhe.sidecar".into(),
                public_key_hex: hex::encode(sidecar_key.verifying_key().to_bytes()),
                status: "active".into(),
            }],
        })
        .unwrap();

        let asset_sha = "ab".repeat(32);
        let anchors_sha = "cd".repeat(32);
        let stmt = json!({
            "_type": IN_TOTO_STATEMENT_TYPE,
            "subject": [{"name": "wasm", "digest": {"sha256": asset_sha}}],
            "predicateType": SIDECAR_PREDICATE_TYPE,
            "predicate": {
                "profile": SIDECAR_PROFILE,
                "c2pa_standard_validation": "VALID",
                "provenance_verification": "VERIFIED",
                "claim_canonical_sha256": claim_sha,
                "manifest_label": "urn:c2pa:wasm",
                "trust_anchors_sha256": anchors_sha,
                "ocsp_network_disabled": true,
                "authority": false
            }
        });
        let stmt_bytes = serde_json::to_vec(&stmt).unwrap();
        let pae = dsse_pae(IN_TOTO_DSSE_PAYLOAD_TYPE, &stmt_bytes);
        let sig = sidecar_key.sign(&pae);

        fn b64(data: &[u8]) -> String {
            const TABLE: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut out = String::new();
            for chunk in data.chunks(3) {
                let b0 = chunk[0] as u32;
                let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
                let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
                let n = (b0 << 16) | (b1 << 8) | b2;
                out.push(TABLE[((n >> 18) & 63) as usize] as char);
                out.push(TABLE[((n >> 12) & 63) as usize] as char);
                out.push(if chunk.len() > 1 {
                    TABLE[((n >> 6) & 63) as usize] as char
                } else {
                    '='
                });
                out.push(if chunk.len() > 2 {
                    TABLE[(n & 63) as usize] as char
                } else {
                    '='
                });
            }
            out
        }

        let verdict = json!({
            "schema": 1,
            "profile": SIDECAR_PROFILE,
            "status": "C2PA_STANDARD_VALID",
            "c2pa_standard_validation": "VALID",
            "provenance_verification": "VERIFIED",
            "asset_sha256": asset_sha,
            "trust_anchors_sha256": anchors_sha,
            "claim_canonical_sha256": claim_sha,
            "manifest_label": "urn:c2pa:wasm",
            "trust_chain_valid": true,
            "ocsp_network_disabled": true,
            "dsse_receipt": {
                "payloadType": IN_TOTO_DSSE_PAYLOAD_TYPE,
                "payload": b64(&stmt_bytes),
                "signatures": [{"keyid": "sidecar-1", "sig": b64(&sig.to_bytes())}]
            },
            "authority": false,
            "findings": []
        })
        .to_string();

        let verified = verify_with_sidecar_verdict(
            &env_json,
            &env_roots,
            Some(&verdict),
            Some(&sidecar_roots),
        )
        .unwrap();
        assert_eq!(verified.status, "SIGNATURE_VALID");
        assert!(verified.signature_verified);
        assert_eq!(verified.c2pa_standard_validation, "VALID");
        assert!(!verified.authority);
    }
}
