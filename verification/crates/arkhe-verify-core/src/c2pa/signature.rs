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
#[cfg(feature = "c2pa-standard")]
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
    let envelope: StandardEnvelope = serde_json::from_str(envelope_json)
        .map_err(|_| VerifyError::InvalidInput("standard C2PA envelope is malformed".into()))?;
    let roots: StandardTrustRoots = serde_json::from_str(trust_roots_json)
        .map_err(|_| VerifyError::InvalidInput("standard C2PA trust roots are malformed".into()))?;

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
    if let Ok(raw) = serde_json::from_str::<Value>(envelope_json) {
        if raw.get("profile").and_then(Value::as_str) == Some(STANDARD_PROFILE) {
            #[cfg(feature = "c2pa-standard")]
            {
                return verify_standard(envelope_json, trust_roots_json);
            }
            #[cfg(not(feature = "c2pa-standard"))]
            {
                return Err(VerifyError::Unsupported(format!(
                    "standard C2PA profile {STANDARD_PROFILE} requires the c2pa-standard feature"
                )));
            }
        }
    }

    let envelope: Envelope = serde_json::from_str(envelope_json)
        .map_err(|_| VerifyError::InvalidInput("signature envelope is malformed".into()))?;
    let roots: TrustRoots = serde_json::from_str(trust_roots_json)
        .map_err(|_| VerifyError::InvalidInput("trust roots are malformed".into()))?;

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
            "standard C2PA/COSE/X.509 validation was not performed locally; supply a c2pa-rs sidecar verdict for standard validation"
                .into(),
            "trust root authenticity, revocation freshness and signer intent remain host obligations"
                .into(),
        ],
    })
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
    let _raw_sidecar_roots = sidecar_trust_roots_json.ok_or_else(|| {
        VerifyError::InvalidInput(
            "sidecar_trust_roots_json is required when verifying a sidecar verdict".into(),
        )
    })?;
    let sidecar: SidecarStandardVerdict = serde_json::from_str(raw_sidecar)
        .map_err(|_| VerifyError::InvalidInput("sidecar standard verdict is malformed".into()))?;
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
    if !matches!(
        sidecar.c2pa_standard_validation.as_str(),
        "VALID" | "INVALID" | "UNTRUSTED"
    ) {
        return Err(VerifyError::InvalidInput(
            "sidecar c2pa_standard_validation must be VALID, INVALID or UNTRUSTED".into(),
        ));
    }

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

#[cfg(all(test, not(feature = "c2pa-standard")))]
mod tests {
    use super::*;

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
}
