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
            "standard C2PA/COSE/X.509 validation was not performed locally; call verify_with_c2pa_asset for in-process standard validation"
                .into(),
            "trust root authenticity, revocation freshness and signer intent remain host obligations"
                .into(),
        ],
    })
}

#[cfg(feature = "c2pa-standard")]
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

    let envelope_claim_sha256 = if base.profile == STANDARD_PROFILE {
        base.claim_canonical_sha256.clone().ok_or_else(|| {
            VerifyError::InvalidInput("verified standard envelope missing claim digest".into())
        })?
    } else {
        let envelope: Envelope = serde_json::from_str(envelope_json)
            .map_err(|_| VerifyError::InvalidInput("signature envelope is malformed".into()))?;
        let canonical = canonicalize_claim_v2(&envelope.claim)?;
        hex::encode(Sha256::digest(&canonical))
    };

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
