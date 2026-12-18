//! Transparent and ZK-backed bounded SPDX-2.3 JSON policy compatibility.
//! Not legal advice, full SPDX conformance validation, SBOM completeness or proof of fulfillment.
use crate::{spdx_tee, spdx_zk};
use arkhe_core::{formal_proof::*, work::WorkIntent, worker::WorkerExecutionRecord, Digest32};
pub use arkhe_spdx_eval::{evaluate_spdx_document, MAX_ARTIFACT_BYTES, MAX_SBOM_BYTES};
use ed25519_dalek::{Signature, VerifyingKey};
use std::collections::HashSet;

pub const CHECKER: &str = CHECKER_SPDX_V1;
pub const CHECKER_ZK: &str = spdx_zk::CHECKER_ZK;
pub const CHECKER_TEE: &str = spdx_tee::CHECKER_TEE;
const MAX_SBOM_ISSUERS: usize = 64;

/// Verify SBOM issuer Ed25519 signatures over `input.sbom_origin_message()`
/// against `policy.trusted_sbom_issuers` and `policy.sbom_issuer_threshold`.
pub fn verify_sbom_origin_signatures(
    input: &LicenseInput,
    policy: &LicensePolicy,
) -> Result<(), &'static str> {
    verify_sbom_origin(input, policy)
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

pub fn evaluate(
    input: &LicenseInput,
    policy: &LicensePolicy,
) -> Result<LicenseOutput, &'static str> {
    if policy.require_zk {
        return Err(
            "capability unavailable: require_zk=true is not supported by transparent SPDX verifier",
        );
    }
    if policy.require_tee {
        return Err(
            "capability unavailable: require_tee=true is not supported by transparent SPDX verifier",
        );
    }
    if policy.version != 1 {
        return Err("unsupported license policy version");
    }
    verify_sbom_origin(input, policy)?;
    evaluate_spdx_document(input, &policy.obligations, &policy.permitted_obligations)
}

pub fn verify(
    proof: &LicenseProof,
    spec: &LicensePolicy,
    policy: Digest32,
    intent: &WorkIntent,
    worker: &WorkerExecutionRecord,
) -> Result<(), &'static str> {
    if proof.policy_digest != policy
        || policy == Digest32::ZERO
        || proof.spec_digest != spec.digest()
        || proof.intent_digest != intent.digest()
        || proof.worker_digest != worker.digest()
        || proof.output.digest() != worker.output_digest
        || proof.output.digest() != intent.parameters_digest
        || !proof.output.compatible
    {
        return Err("license proof binding mismatch");
    }

    if spec.require_zk && spec.require_tee {
        return Err("ambiguous license policy: cannot require both ZK and TEE modes");
    }

    if spec.require_tee {
        // TEE mode: must use v2-tee checker, must NOT disclose raw SBOM/artifact bytes,
        // and must carry a verified Intel TDX DCAP quote receipt bound to pinned MRTD/RTMR.
        if proof.checker != CHECKER_TEE {
            return Err("TEE license policy requires arkhe/spdx23-obligations/v2-tee checker");
        }
        if proof.input.is_some() {
            return Err("TEE license proof must not disclose raw SBOM or artifact bytes");
        }
        if proof.zk_receipt.is_some() {
            return Err("TEE license proof must not carry a ZK receipt");
        }
        let receipt = proof
            .tee_receipt
            .as_ref()
            .ok_or("missing TEE receipt for require_tee license policy")?;
        spdx_tee::verify_spdx_tee_receipt(receipt, spec)?;
        if receipt.journal_digest != worker.input_digest
            || receipt.public_inputs.sbom_digest != proof.output.sbom_digest
            || receipt.public_inputs.artifact_digest != proof.output.artifact_digest
            || !worker.evidence_refs.contains(&proof.output.sbom_digest)
            || proof.output.artifact_digest != intent.target
        {
            return Err("TEE license proof commitment mismatch");
        }
        return Ok(());
    }

    if spec.require_zk {
        // ZK mode: must use v2-zk checker, must NOT disclose raw SBOM/artifact bytes,
        // and must carry a verified zkVM receipt bound to the pinned guest image ID.
        if proof.checker != CHECKER_ZK {
            return Err("ZK license policy requires arkhe/spdx23-obligations/v2-zk checker");
        }
        if proof.input.is_some() {
            return Err("ZK license proof must not disclose raw SBOM or artifact bytes");
        }
        if proof.tee_receipt.is_some() {
            return Err("ZK license proof must not carry a TEE receipt");
        }
        let receipt = proof
            .zk_receipt
            .as_ref()
            .ok_or("missing ZK receipt for require_zk license policy")?;
        spdx_zk::verify_spdx_zk_receipt(receipt, spec)?;
        if receipt.journal_digest != worker.input_digest
            || receipt.public_inputs.sbom_digest != proof.output.sbom_digest
            || receipt.public_inputs.artifact_digest != proof.output.artifact_digest
            || !worker.evidence_refs.contains(&proof.output.sbom_digest)
            || proof.output.artifact_digest != intent.target
        {
            return Err("ZK license proof commitment mismatch");
        }
        return Ok(());
    }

    // Transparent v1 mode (backward compatible).
    if proof.checker != CHECKER || proof.zk_receipt.is_some() || proof.tee_receipt.is_some() {
        return Err("license proof checker mismatch");
    }
    let input = proof
        .input
        .as_ref()
        .ok_or("missing transparent license proof input")?;
    // Reject oversized untrusted transport before allocating its canonical hash.
    if input.spdx_json.len() > MAX_SBOM_BYTES || input.artifact.len() > MAX_ARTIFACT_BYTES {
        return Err("license proof input outside bounds");
    }
    if input.digest() != worker.input_digest
        || !worker.evidence_refs.contains(&input.sbom_digest())
        || input.artifact_digest() != intent.target
    {
        return Err("license proof binding mismatch");
    }
    let output = evaluate(input, spec)?;
    if output.digest() != proof.output.digest() {
        return Err("license certificate result mismatch");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::sha256;
    use ed25519_dalek::{Signer, SigningKey};
    use std::collections::{BTreeMap, BTreeSet};

    fn sample_spdx_opts(
        artifact: &[u8],
        expr: &str,
        files_analyzed: bool,
        pvc: Option<serde_json::Value>,
        files: serde_json::Value,
    ) -> String {
        let checksum = hex::encode(sha256(artifact));
        let mut pkg = serde_json::json!({
            "SPDXID": "SPDXRef-root",
            "name": "proprietary-artifact",
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": files_analyzed,
            "licenseConcluded": expr,
            "licenseDeclared": expr,
            "copyrightText": "Copyright 2026 Supplier Corp",
            "checksums": [{"algorithm": "SHA256", "checksumValue": checksum}]
        });
        if let Some(code) = pvc {
            pkg["packageVerificationCode"] = code;
        }
        serde_json::json!({
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "confidential-supply-chain-sbom",
            "documentNamespace": "https://supplier.example/spdx/confidential-1",
            "creationInfo": {
                "creators": ["Organization: Supplier Corp"],
                "created": "2026-12-11T00:00:00Z"
            },
            "documentDescribes": ["SPDXRef-root"],
            "packages": [pkg],
            "files": files
        })
        .to_string()
    }

    fn sample_spdx(artifact: &[u8], expr: &str) -> String {
        sample_spdx_opts(artifact, expr, false, None, serde_json::json!([]))
    }

    fn governance_registry(gov_key: &SigningKey) -> SignedLicensePolicyRegistry {
        let unsigned = SignedLicensePolicyRegistry {
            version: 1,
            registry_id: "arkhe-gov-spdx-obligations-2026-q4".into(),
            obligations: BTreeMap::from([
                (
                    "MIT".into(),
                    BTreeSet::from(["attribution".into(), "license-copy".into()]),
                ),
                (
                    "Apache-2.0".into(),
                    BTreeSet::from(["attribution".into(), "license-copy".into(), "notice".into()]),
                ),
                (
                    "BSD-2-Clause".into(),
                    BTreeSet::from(["attribution".into()]),
                ),
                ("GPL-3.0-only".into(), BTreeSet::from(["source".into()])),
            ]),
            permitted_obligations: BTreeSet::from([
                "attribution".into(),
                "license-copy".into(),
                "notice".into(),
            ]),
            governance_public_key: [0u8; 32],
            signature_hex: String::new(),
        };
        spdx_zk::sign_policy_registry(unsigned, gov_key)
    }

    #[test]
    fn evaluate_spdx_document_accepts_files_analyzed_true_with_valid_pvc() {
        let gov_key = SigningKey::from_bytes(&[41u8; 32]);
        let registry = governance_registry(&gov_key);
        let artifact = b"compiled-release-binary".to_vec();
        let doc = sample_spdx_opts(
            &artifact,
            "MIT AND Apache-2.0",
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
        let input = LicenseInput {
            spdx_json: doc,
            artifact,
            sbom_signatures: vec![],
        };
        let out = evaluate_spdx_document(
            &input,
            &registry.obligations,
            &registry.permitted_obligations,
        )
        .expect("valid SPDX-2.3 document with filesAnalyzed=true must pass");
        assert!(out.compatible);
    }

    #[test]
    fn evaluate_spdx_document_rejects_missing_or_malformed_pvc() {
        let gov_key = SigningKey::from_bytes(&[41u8; 32]);
        let registry = governance_registry(&gov_key);
        let artifact = b"compiled-release-binary".to_vec();

        // Missing packageVerificationCode when filesAnalyzed=true.
        let missing_pvc = LicenseInput {
            spdx_json: sample_spdx_opts(&artifact, "MIT", true, None, serde_json::json!([])),
            artifact: artifact.clone(),
            sbom_signatures: vec![],
        };
        let err = evaluate_spdx_document(
            &missing_pvc,
            &registry.obligations,
            &registry.permitted_obligations,
        )
        .unwrap_err();
        assert!(err.contains("packageVerificationCode"));

        // Malformed (non-SHA1) packageVerificationCode when filesAnalyzed=true.
        let bad_pvc = LicenseInput {
            spdx_json: sample_spdx_opts(
                &artifact,
                "MIT",
                true,
                Some(serde_json::json!({"packageVerificationCodeValue": "not-sha1"})),
                serde_json::json!([]),
            ),
            artifact: artifact.clone(),
            sbom_signatures: vec![],
        };
        let err = evaluate_spdx_document(
            &bad_pvc,
            &registry.obligations,
            &registry.permitted_obligations,
        )
        .unwrap_err();
        assert!(err.contains("packageVerificationCode"));

        // packageVerificationCode forbidden when filesAnalyzed=false.
        let forbidden_pvc = LicenseInput {
            spdx_json: sample_spdx_opts(
                &artifact,
                "MIT",
                false,
                Some(serde_json::json!({
                    "packageVerificationCodeValue": "d6a770ba38583ed4bb4525bd96e50461655d2758"
                })),
                serde_json::json!([]),
            ),
            artifact,
            sbom_signatures: vec![],
        };
        let err = evaluate_spdx_document(
            &forbidden_pvc,
            &registry.obligations,
            &registry.permitted_obligations,
        )
        .unwrap_err();
        assert!(err.contains("forbidden"));
    }

    #[test]
    fn transparent_files_analyzed_false_with_signed_issuer_passes() {
        let gov_key = SigningKey::from_bytes(&[41u8; 32]);
        let issuer_key = SigningKey::from_bytes(&[42u8; 32]);
        let registry = governance_registry(&gov_key);
        let artifact = b"transparent-v1-artifact".to_vec();
        let mut input = LicenseInput {
            spdx_json: sample_spdx(&artifact, "MIT"),
            artifact,
            sbom_signatures: vec![],
        };
        let sig = issuer_key.sign(&input.sbom_origin_message());
        input.sbom_signatures.push(SbomIssuerSignature {
            key_id: "issuer-1".into(),
            signature_hex: hex::encode(sig.to_bytes()),
        });
        let policy = LicensePolicy {
            version: 1,
            obligations: registry.obligations,
            permitted_obligations: registry.permitted_obligations,
            require_zk: false,
            zk_config: None,
            require_tee: false,
            tee_config: None,
            trusted_sbom_issuers: BTreeMap::from([(
                "issuer-1".into(),
                issuer_key.verifying_key().to_bytes(),
            )]),
            sbom_issuer_threshold: 1,
            sigstore_oidc_policy: None,
        };
        let out = evaluate(&input, &policy).expect("backward-compatible v1 SBOM must pass");
        assert!(out.compatible);
    }

    #[test]
    fn transparent_spdx_enforces_sbom_origin_and_package_verification_code() {
        use ed25519_dalek::Signer;

        let issuer_key = SigningKey::from_bytes(&[71u8; 32]);
        let artifact = b"transparent-release-binary".to_vec();
        let checksum = hex::encode(sha256(&artifact));

        let build_doc = |files_analyzed: bool, pvc: Option<serde_json::Value>| {
            let mut pkg = serde_json::json!({
                "SPDXID": "SPDXRef-root",
                "name": "transparent-pkg",
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": files_analyzed,
                "licenseConcluded": "MIT",
                "licenseDeclared": "MIT",
                "copyrightText": "Copyright 2026 Arkhe",
                "checksums": [{"algorithm": "SHA256", "checksumValue": checksum}]
            });
            if let Some(code) = pvc {
                pkg["packageVerificationCode"] = code;
            }
            serde_json::json!({
                "spdxVersion": "SPDX-2.3",
                "dataLicense": "CC0-1.0",
                "SPDXID": "SPDXRef-DOCUMENT",
                "name": "transparent-sbom",
                "documentNamespace": "https://arkhe.example/spdx/transparent-1",
                "creationInfo": {
                    "creators": ["Tool: arkhe-test"],
                    "created": "2026-12-12T00:00:00Z"
                },
                "documentDescribes": ["SPDXRef-root"],
                "packages": [pkg]
            })
            .to_string()
        };

        let policy = LicensePolicy {
            version: 1,
            obligations: BTreeMap::from([("MIT".into(), BTreeSet::from(["attribution".into()]))]),
            permitted_obligations: BTreeSet::from(["attribution".into()]),
            require_zk: false,
            trusted_sbom_issuers: BTreeMap::from([(
                "issuer-1".into(),
                issuer_key.verifying_key().to_bytes(),
            )]),
            sbom_issuer_threshold: 1,
            zk_config: None,
            require_tee: false,
            tee_config: None,
            sigstore_oidc_policy: None,
        };

        let sign_input = |spdx_json: String| {
            let mut input = LicenseInput {
                spdx_json,
                artifact: artifact.clone(),
                sbom_signatures: vec![],
            };
            let sig = issuer_key.sign(&input.sbom_origin_message());
            input.sbom_signatures.push(SbomIssuerSignature {
                key_id: "issuer-1".into(),
                signature_hex: hex::encode(sig.to_bytes()),
            });
            input
        };

        // Valid filesAnalyzed=true with 40-char lowercase SHA-1 packageVerificationCode succeeds.
        let valid_input = sign_input(build_doc(
            true,
            Some(serde_json::json!({
                "packageVerificationCodeValue": "d6a770ba38583ed4bb4525bd96e50461655d2758"
            })),
        ));
        assert!(evaluate(&valid_input, &policy).is_ok());

        // Invalid SHA-1 hex in packageVerificationCode is rejected.
        let bad_pvc = sign_input(build_doc(
            true,
            Some(serde_json::json!({
                "packageVerificationCodeValue": "not-a-valid-sha1"
            })),
        ));
        assert_eq!(
            evaluate(&bad_pvc, &policy).unwrap_err(),
            "invalid packageVerificationCode"
        );

        // Missing packageVerificationCode when filesAnalyzed=true is rejected.
        let missing_pvc = sign_input(build_doc(true, None));
        assert_eq!(
            evaluate(&missing_pvc, &policy).unwrap_err(),
            "filesAnalyzed=true package missing packageVerificationCode"
        );

        // packageVerificationCode when filesAnalyzed=false is rejected.
        let forbidden_pvc = sign_input(build_doc(
            false,
            Some(serde_json::json!({
                "packageVerificationCodeValue": "d6a770ba38583ed4bb4525bd96e50461655d2758"
            })),
        ));
        assert_eq!(
            evaluate(&forbidden_pvc, &policy).unwrap_err(),
            "packageVerificationCode forbidden when filesAnalyzed is false"
        );

        // Duplicate issuer signature is rejected.
        let mut dup_sig = valid_input.clone();
        dup_sig
            .sbom_signatures
            .push(dup_sig.sbom_signatures[0].clone());
        assert_eq!(
            evaluate(&dup_sig, &policy).unwrap_err(),
            "duplicate SBOM issuer signature"
        );

        // Weak issuer key (small-order Ed25519 identity point) is rejected.
        let mut weak_policy = policy.clone();
        weak_policy.trusted_sbom_issuers.insert(
            "weak".into(),
            [
                1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0,
            ],
        );
        assert_eq!(
            evaluate(&valid_input, &weak_policy).unwrap_err(),
            "weak trusted SBOM issuer key"
        );

        // Backward-compatible JSON deserialization with omitted default fields.
        let legacy_policy: LicensePolicy = serde_json::from_value(serde_json::json!({
            "version": 1,
            "obligations": { "MIT": ["attribution"] },
            "permitted_obligations": ["attribution"],
            "require_zk": false
        }))
        .unwrap();
        assert!(legacy_policy.trusted_sbom_issuers.is_empty());
        assert_eq!(legacy_policy.sbom_issuer_threshold, 1);
        assert!(legacy_policy.zk_config.is_none());

        let legacy_input: LicenseInput = serde_json::from_value(serde_json::json!({
            "spdx_json": "{}",
            "artifact": [1, 2, 3]
        }))
        .unwrap();
        assert!(legacy_input.sbom_signatures.is_empty());
        assert!(!legacy_policy.require_tee);
        assert!(legacy_policy.tee_config.is_none());
    }

    #[test]
    fn tee_license_policy_enforces_non_disclosure_and_checker_mode() {
        use arkhe_core::work::{ContextEntry, ContextKind, RequestIdentity, WorkIntentType};
        use arkhe_core::worker::CognitiveOperation;

        let artifact = b"confidential-tee-artifact".to_vec();
        let input = LicenseInput {
            spdx_json: sample_spdx(&artifact, "MIT"),
            artifact,
            sbom_signatures: vec![],
        };
        let policy = LicensePolicy {
            version: 1,
            obligations: BTreeMap::from([("MIT".into(), BTreeSet::from(["attribution".into()]))]),
            permitted_obligations: BTreeSet::from(["attribution".into()]),
            require_zk: false,
            zk_config: None,
            require_tee: true,
            tee_config: Some(TeeLicenseConfig {
                pinned_measurements: vec![TeeMeasurementPin {
                    mr_td_hex: "aa".repeat(48),
                    rtmrs_hex: [None, None, None, None],
                }],
                collateral_policy: TeeCollateralPolicy::StrictLivePccs,
                max_collateral_ttl_secs: 3600,
                governance_public_key: [0x11u8; 32],
                governance_key_id: "gov-root-v1".into(),
                policy_bundle_digest: Digest32([0x22u8; 32]),
                min_policy_version: 1,
                allowed_tcb_statuses: vec!["UpToDate".into()],
            }),
            trusted_sbom_issuers: BTreeMap::new(),
            sbom_issuer_threshold: 1,
            sigstore_oidc_policy: None,
        };

        // Transparent evaluate() rejects require_tee=true.
        assert!(evaluate(&input, &policy)
            .unwrap_err()
            .contains("require_tee=true"));

        let output = LicenseOutput {
            compatible: true,
            sbom_digest: input.sbom_digest(),
            artifact_digest: input.artifact_digest(),
        };
        let policy_digest = Digest32([9u8; 32]);
        let worker = WorkerExecutionRecord {
            classification: None,
            operation: Some(CognitiveOperation::Analyze),
            module_id: "spdx-tee-worker".into(),
            module_version: "2".into(),
            input_digest: Digest32([0x33u8; 32]),
            output_digest: output.digest(),
            evidence_refs: vec![output.sbom_digest],
            confidence_bps: None,
            uncertainty_note: None,
            execution_id: "tee-spdx-1".into(),
            formal_invariant_proof: None,
        };
        let intent = WorkIntent {
            requested_by: "supplier".into(),
            intent_type: WorkIntentType::ApproveExpense,
            target: output.artifact_digest,
            parameters_digest: output.digest(),
            context: vec![
                ContextEntry {
                    kind: ContextKind::SourceReport,
                    hash: Digest32([0x33u8; 32]),
                },
                ContextEntry {
                    kind: ContextKind::AnalysisRecord,
                    hash: worker.digest(),
                },
            ],
            context_refs: vec![],
            request_identity: RequestIdentity::new(b"tee-spdx-1"),
            claimed_created_at: 0,
        };

        // Attaching raw SBOM/artifact bytes in LicenseProof.input is rejected under v2-tee.
        let disclosed_proof = LicenseProof {
            checker: CHECKER_TEE.into(),
            policy_digest,
            spec_digest: policy.digest(),
            intent_digest: intent.digest(),
            worker_digest: worker.digest(),
            input: Some(input),
            output: output.clone(),
            zk_receipt: None,
            tee_receipt: None,
        };
        assert_eq!(
            verify(&disclosed_proof, &policy, policy_digest, &intent, &worker).unwrap_err(),
            "TEE license proof must not disclose raw SBOM or artifact bytes"
        );

        // Wrong checker (v1) is rejected under require_tee.
        let wrong_checker = LicenseProof {
            checker: CHECKER.into(),
            policy_digest,
            spec_digest: policy.digest(),
            intent_digest: intent.digest(),
            worker_digest: worker.digest(),
            input: None,
            output,
            zk_receipt: None,
            tee_receipt: None,
        };
        assert_eq!(
            verify(&wrong_checker, &policy, policy_digest, &intent, &worker).unwrap_err(),
            "TEE license policy requires arkhe/spdx23-obligations/v2-tee checker"
        );
    }
}
