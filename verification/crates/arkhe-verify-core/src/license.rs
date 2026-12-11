//! Transparent, bounded SPDX-2.3 JSON policy compatibility. Not legal advice,
//! full SPDX conformance validation, SBOM completeness or proof of fulfillment.
use crate::hash::sha256;
use arkhe_core::{formal_proof::*, work::WorkIntent, worker::WorkerExecutionRecord, Digest32};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use std::collections::HashSet;
pub const CHECKER: &str = "arkhe/spdx23-obligations/v1";
const MAX_SBOM_ISSUERS: usize = 64;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Document {
    spdx_version: String,
    data_license: String,
    #[serde(rename = "SPDXID")]
    id: String,
    name: String,
    document_namespace: String,
    creation_info: Creation,
    document_describes: Vec<String>,
    packages: Vec<Package>,
    #[serde(default)]
    files: Vec<File>,
    #[serde(default)]
    snippets: Vec<serde_json::Value>,
    #[serde(default)]
    external_document_refs: Vec<serde_json::Value>,
}
#[derive(Deserialize)]
struct Creation {
    creators: Vec<String>,
    created: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PackageVerificationCode {
    package_verification_code_value: String,
    #[serde(default)]
    package_verification_code_excluded_files: Vec<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Package {
    #[serde(rename = "SPDXID")]
    id: String,
    name: String,
    download_location: String,
    files_analyzed: bool,
    #[serde(default)]
    package_verification_code: Option<PackageVerificationCode>,
    license_concluded: String,
    license_declared: String,
    copyright_text: String,
    #[serde(default)]
    checksums: Vec<Checksum>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct File {
    #[serde(rename = "SPDXID")]
    id: String,
    file_name: String,
    license_concluded: String,
    license_info_in_files: Vec<String>,
    copyright_text: String,
    checksums: Vec<Checksum>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Checksum {
    algorithm: String,
    checksum_value: String,
}

fn is_valid_sha1_hex(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn verify_sbom_origin(input: &LicenseInput, policy: &LicensePolicy) -> Result<(), &'static str> {
    let threshold = usize::from(policy.sbom_issuer_threshold);
    if threshold == 0 {
        return Err("invalid SBOM issuer threshold");
    }
    if policy.trusted_sbom_issuers.is_empty()
        || policy.trusted_sbom_issuers.len() > MAX_SBOM_ISSUERS
        || policy.trusted_sbom_issuers.len() < threshold
    {
        return Err("invalid trusted SBOM issuer keyset");
    }
    let mut seen_keys = Vec::with_capacity(policy.trusted_sbom_issuers.len());
    for (key_id, key_bytes) in &policy.trusted_sbom_issuers {
        if key_id.trim().is_empty() || seen_keys.contains(key_bytes) {
            return Err("invalid trusted SBOM issuer keyset");
        }
        let verifying = VerifyingKey::from_bytes(key_bytes)
            .map_err(|_| "invalid trusted SBOM issuer keyset")?;
        if verifying.is_weak() {
            return Err("weak trusted SBOM issuer key");
        }
        seen_keys.push(*key_bytes);
    }
    if input.sbom_signatures.is_empty() || input.sbom_signatures.len() > MAX_SBOM_ISSUERS {
        return Err("missing or unbounded SBOM issuer signatures");
    }
    let message = input.sbom_origin_message();
    let mut accepted_ids = HashSet::with_capacity(input.sbom_signatures.len());
    for sig in &input.sbom_signatures {
        let Some(key_bytes) = policy.trusted_sbom_issuers.get(&sig.key_id) else {
            return Err("untrusted SBOM issuer signature");
        };
        if !accepted_ids.insert(sig.key_id.as_str()) {
            return Err("duplicate SBOM issuer signature");
        }
        let key = VerifyingKey::from_bytes(key_bytes)
            .map_err(|_| "invalid trusted SBOM issuer keyset")?;
        let raw = hex::decode(&sig.signature_hex).map_err(|_| "invalid SBOM issuer signature")?;
        let signature = Signature::from_slice(&raw).map_err(|_| "invalid SBOM issuer signature")?;
        key.verify_strict(&message, &signature)
            .map_err(|_| "invalid SBOM issuer signature")?;
    }
    if accepted_ids.len() < threshold {
        return Err("insufficient SBOM issuer signatures");
    }
    Ok(())
}

fn expression_allowed(text: &str, policy: &LicensePolicy) -> Result<bool, &'static str> {
    if text.len() > 4096 {
        return Err("license expression too long");
    }
    let expr = spdx::Expression::parse(text).map_err(|_| "unsupported SPDX expression")?;
    Ok(expr.evaluate(|req| {
        policy
            .obligations
            .get(&req.to_string())
            .is_some_and(|required| required.is_subset(&policy.permitted_obligations))
    }))
}

pub fn evaluate(
    input: &LicenseInput,
    policy: &LicensePolicy,
) -> Result<LicenseOutput, &'static str> {
    if policy.require_zk {
        return Err(
            "capability unavailable: require_zk=true is not supported by transparent SPDX verifier",
        );
    }
    if policy.version != 1 {
        return Err("unsupported license policy version");
    }
    if input.spdx_json.len() > 512 * 1024
        || input.artifact.len() > 16 * 1024 * 1024
        || input.artifact.is_empty()
        || policy.obligations.is_empty()
        || policy.obligations.len() > 256
    {
        return Err("license input or policy outside bounds");
    }
    verify_sbom_origin(input, policy)?;
    // Struct deserialization rejects duplicate recognized fields. This parser
    // intentionally supports a strict subset, not arbitrary SPDX documents.
    let doc: Document =
        serde_json::from_str(&input.spdx_json).map_err(|_| "invalid SPDX document")?;
    if doc.spdx_version != "SPDX-2.3"
        || doc.data_license != "CC0-1.0"
        || doc.id != "SPDXRef-DOCUMENT"
        || doc.name.trim().is_empty()
        || !doc.document_namespace.starts_with("https://")
        || doc.creation_info.creators.is_empty()
        || doc.creation_info.created.trim().is_empty()
        || doc.document_describes.len() != 1
        || doc.packages.is_empty()
        || doc.packages.len() > 256
        || doc.files.len() > 4096
        || !doc.snippets.is_empty()
        || !doc.external_document_refs.is_empty()
    {
        return Err("SPDX document outside licensing subset");
    }
    let mut ids = HashSet::from([doc.id.as_str()]);
    let mut root_found = false;
    for p in &doc.packages {
        if !p.id.starts_with("SPDXRef-")
            || !ids.insert(&p.id)
            || p.name.trim().is_empty()
            || p.download_location.trim().is_empty()
            || p.copyright_text.trim().is_empty()
            || p.license_declared.trim().is_empty()
            || !expression_allowed(&p.license_concluded, policy)?
        {
            return Err("package license obligations rejected");
        }
        if p.files_analyzed {
            let Some(pvc) = &p.package_verification_code else {
                return Err("filesAnalyzed=true package missing packageVerificationCode");
            };
            if !is_valid_sha1_hex(&pvc.package_verification_code_value)
                || pvc.package_verification_code_excluded_files.len() > 256
                || pvc
                    .package_verification_code_excluded_files
                    .iter()
                    .any(|f| f.trim().is_empty())
            {
                return Err("invalid packageVerificationCode");
            }
        } else if p.package_verification_code.is_some() {
            return Err("packageVerificationCode forbidden when filesAnalyzed is false");
        }
        if p.id == doc.document_describes[0] {
            let sums: Vec<_> = p
                .checksums
                .iter()
                .filter(|c| c.algorithm == "SHA256")
                .collect();
            if sums.len() != 1 || sums[0].checksum_value != hex::encode(sha256(&input.artifact)) {
                return Err("SPDX root package does not bind artifact SHA256");
            }
            root_found = true;
        }
    }
    for f in &doc.files {
        if !f.id.starts_with("SPDXRef-")
            || !ids.insert(&f.id)
            || f.file_name.trim().is_empty()
            || f.copyright_text.trim().is_empty()
            || f.checksums.is_empty()
            || f.license_info_in_files.is_empty()
            || !expression_allowed(&f.license_concluded, policy)?
        {
            return Err("file license obligations rejected");
        }
        // Do not discard separately discovered licensing information.
        for expr in &f.license_info_in_files {
            if !expression_allowed(expr, policy)? {
                return Err("file discovered license rejected");
            }
        }
    }
    if !root_found {
        return Err("missing described root package");
    }
    Ok(LicenseOutput {
        compatible: true,
        sbom_digest: input.sbom_digest(),
        artifact_digest: input.artifact_digest(),
    })
}

pub fn verify(
    proof: &LicenseProof,
    spec: &LicensePolicy,
    policy: Digest32,
    intent: &WorkIntent,
    worker: &WorkerExecutionRecord,
) -> Result<(), &'static str> {
    // Reject oversized untrusted transport before allocating its canonical hash.
    if proof.input.spdx_json.len() > 512 * 1024 || proof.input.artifact.len() > 16 * 1024 * 1024 {
        return Err("license proof input outside bounds");
    }
    if proof.checker != CHECKER
        || proof.policy_digest != policy
        || policy == Digest32::ZERO
        || proof.spec_digest != spec.digest()
        || proof.intent_digest != intent.digest()
        || proof.worker_digest != worker.digest()
        || proof.input.digest() != worker.input_digest
        || !worker.evidence_refs.contains(&proof.input.sbom_digest())
        || proof.output.digest() != worker.output_digest
        || proof.output.digest() != intent.parameters_digest
        || proof.input.artifact_digest() != intent.target
        || !proof.output.compatible
    {
        return Err("license proof binding mismatch");
    }
    let output = evaluate(&proof.input, spec)?;
    if output.digest() != proof.output.digest() {
        return Err("license certificate result mismatch");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use std::collections::{BTreeMap, BTreeSet};

    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn base_policy(issuer: &SigningKey) -> LicensePolicy {
        LicensePolicy {
            version: 1,
            obligations: BTreeMap::from([
                (
                    "MIT".into(),
                    BTreeSet::from(["attribution".into(), "license-copy".into()]),
                ),
                (
                    "Apache-2.0".into(),
                    BTreeSet::from(["attribution".into(), "notice".into()]),
                ),
                ("GPL-3.0-only".into(), BTreeSet::from(["source".into()])),
            ]),
            permitted_obligations: BTreeSet::from([
                "attribution".into(),
                "license-copy".into(),
                "notice".into(),
            ]),
            require_zk: false,
            trusted_sbom_issuers: BTreeMap::from([(
                "sbom-issuer-1".into(),
                issuer.verifying_key().to_bytes(),
            )]),
            sbom_issuer_threshold: 1,
        }
    }

    fn signed_input(spdx_json: String, artifact: Vec<u8>, issuer: &SigningKey) -> LicenseInput {
        let mut input = LicenseInput {
            spdx_json,
            artifact,
            sbom_signatures: vec![],
        };
        let sig = issuer.sign(&input.sbom_origin_message());
        input.sbom_signatures.push(SbomIssuerSignature {
            key_id: "sbom-issuer-1".into(),
            signature_hex: hex::encode(sig.to_bytes()),
        });
        input
    }

    fn spdx_doc(
        artifact: &[u8],
        files_analyzed: bool,
        pvc: Option<serde_json::Value>,
        files: serde_json::Value,
    ) -> String {
        let mut pkg = serde_json::json!({
            "SPDXID": "SPDXRef-root",
            "name": "release-artifact",
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": files_analyzed,
            "licenseConcluded": "MIT",
            "licenseDeclared": "MIT",
            "copyrightText": "Copyright 2026 Arkhe",
            "checksums": [{"algorithm": "SHA256", "checksumValue": hex::encode(sha256(artifact))}]
        });
        if let Some(code) = pvc {
            pkg["packageVerificationCode"] = code;
        }
        serde_json::json!({
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "release-sbom",
            "documentNamespace": "https://arkhe.example/spdx/release-1",
            "creationInfo": {"creators": ["Tool: arkhe-sbom-1.0"], "created": "2026-12-11T00:00:00Z"},
            "documentDescribes": ["SPDXRef-root"],
            "packages": [pkg],
            "files": files
        })
        .to_string()
    }

    #[test]
    fn files_analyzed_true_accepts_valid_package_verification_code() {
        let issuer = signing_key(41);
        let artifact = b"compiled-release-binary".to_vec();
        let doc = spdx_doc(
            &artifact,
            true,
            Some(serde_json::json!({
                "packageVerificationCodeValue": "d6a770ba38583ed4bb4525bd96e50461655d2758",
                "packageVerificationCodeExcludedFiles": ["./release.spdx.json"]
            })),
            serde_json::json!([{
                "SPDXID": "SPDXRef-file-1",
                "fileName": "./src/main.rs",
                "licenseConcluded": "MIT",
                "licenseInfoInFiles": ["MIT"],
                "copyrightText": "Copyright 2026 Arkhe",
                "checksums": [{"algorithm": "SHA256", "checksumValue": hex::encode(sha256(b"fn main() {}"))}]
            }]),
        );
        let input = signed_input(doc, artifact, &issuer);
        let policy = base_policy(&issuer);
        let out = evaluate(&input, &policy).expect("valid analyzed package should pass");
        assert!(out.compatible);
    }

    #[test]
    fn files_analyzed_true_rejects_missing_or_malformed_verification_code() {
        let issuer = signing_key(42);
        let artifact = b"compiled-release-binary".to_vec();
        let policy = base_policy(&issuer);

        let missing_pvc = spdx_doc(&artifact, true, None, serde_json::json!([]));
        let err = evaluate(
            &signed_input(missing_pvc, artifact.clone(), &issuer),
            &policy,
        )
        .unwrap_err();
        assert!(err.contains("packageVerificationCode"));

        let bad_pvc = spdx_doc(
            &artifact,
            true,
            Some(serde_json::json!({"packageVerificationCodeValue": "not-sha1"})),
            serde_json::json!([]),
        );
        let err = evaluate(&signed_input(bad_pvc, artifact.clone(), &issuer), &policy).unwrap_err();
        assert!(err.contains("packageVerificationCode"));

        let forbidden_pvc = spdx_doc(
            &artifact,
            false,
            Some(
                serde_json::json!({"packageVerificationCodeValue": "d6a770ba38583ed4bb4525bd96e50461655d2758"}),
            ),
            serde_json::json!([]),
        );
        let err = evaluate(&signed_input(forbidden_pvc, artifact, &issuer), &policy).unwrap_err();
        assert!(err.contains("forbidden"));
    }

    #[test]
    fn tampered_or_missing_sbom_issuer_signature_is_rejected() {
        let issuer = signing_key(43);
        let rogue = signing_key(44);
        let artifact = b"release-bytes".to_vec();
        let doc = spdx_doc(&artifact, false, None, serde_json::json!([]));
        let policy = base_policy(&issuer);

        // Unsigned SBOM rejected.
        let unsigned = LicenseInput {
            spdx_json: doc.clone(),
            artifact: artifact.clone(),
            sbom_signatures: vec![],
        };
        assert!(evaluate(&unsigned, &policy).is_err());

        // Rogue issuer signature rejected.
        let mut rogue_input = LicenseInput {
            spdx_json: doc.clone(),
            artifact: artifact.clone(),
            sbom_signatures: vec![],
        };
        rogue_input.sbom_signatures.push(SbomIssuerSignature {
            key_id: "sbom-issuer-1".into(),
            signature_hex: hex::encode(rogue.sign(&rogue_input.sbom_origin_message()).to_bytes()),
        });
        assert!(evaluate(&rogue_input, &policy).is_err());

        // Tampered signature byte rejected.
        let mut tampered = signed_input(doc, artifact, &issuer);
        let mut sig_bytes = hex::decode(&tampered.sbom_signatures[0].signature_hex).unwrap();
        sig_bytes[0] ^= 0xff;
        tampered.sbom_signatures[0].signature_hex = hex::encode(sig_bytes);
        assert!(evaluate(&tampered, &policy).is_err());
    }

    #[test]
    fn require_zk_returns_clear_capability_error() {
        let issuer = signing_key(45);
        let artifact = b"release-bytes".to_vec();
        let doc = spdx_doc(&artifact, false, None, serde_json::json!([]));
        let input = signed_input(doc, artifact, &issuer);
        let mut policy = base_policy(&issuer);
        policy.require_zk = true;
        let err = evaluate(&input, &policy).unwrap_err();
        assert!(err.contains("capability unavailable"));
        assert!(err.contains("require_zk"));
    }
}
