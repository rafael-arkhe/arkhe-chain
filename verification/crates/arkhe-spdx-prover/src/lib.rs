//! Off-gate RISC Zero zkVM guest prover for `arkhe/spdx23-obligations/v2-zk`.
//!
//! This crate isolates the heavy RISC Zero STARK prover stack (`risc0-zkvm/prove`,
//! `risc0-binfmt`, `risc0-zkos-v1compat`, and the embedded guest ELF) from
//! `arkhe-verify-core` so real-time verification crates such as `arkhe-kernel`
//! and `arkhe-governance` can never pull native C++ prover circuits into their
//! trusted computing base via Cargo feature unification.

#[cfg(feature = "local-prover")]
use arkhe_core::formal_proof::ZkSpdxPublicInputs;
use arkhe_core::formal_proof::{
    LicenseInput, LicensePolicy, SignedLicensePolicyRegistry, ZkSpdxReceipt,
};
use arkhe_spdx_eval::SpdxZkGuestInput;
pub use arkhe_spdx_eval::{
    sign_policy_registry, sign_sbom_digest, verify_policy_registry, verify_sbom_issuer_signature,
    CHECKER_ZK, MAX_ARTIFACT_BYTES, MAX_SBOM_BYTES,
};
pub use arkhe_verify_core::spdx_zk::verify_spdx_zk_receipt;
use subtle::ConstantTimeEq;

/// Reproducibly-compiled RISC Zero guest ELF binary for `arkhe/spdx23-obligations/v2-zk`.
pub const SPDX_ZK_GUEST_ELF: &[u8] = include_bytes!("../../../spdx-zk-guest/elf/spdx-zk-guest.elf");

/// Combined RISC Zero v2/v3 `ProgramBinary` (user ELF + `V1COMPAT_ELF` kernel).
#[cfg(feature = "local-prover")]
pub fn guest_program_binary() -> &'static [u8] {
    static PROGRAM_BINARY: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    PROGRAM_BINARY.get_or_init(|| {
        risc0_binfmt::ProgramBinary::new(SPDX_ZK_GUEST_ELF, risc0_zkos_v1compat::V1COMPAT_ELF)
            .encode()
    })
}

/// Deterministic guest image ID derived from the compiled RISC Zero guest ELF.
pub fn guest_image_id() -> [u8; 32] {
    #[cfg(feature = "local-prover")]
    {
        static IMAGE_ID: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
        *IMAGE_ID.get_or_init(|| {
            let digest = risc0_binfmt::compute_image_id(guest_program_binary())
                .expect("compiled SPDX zkVM guest ELF must have a valid RISC Zero image ID");
            let mut bytes = [0u8; 32];
            bytes.copy_from_slice(digest.as_bytes());
            bytes
        })
    }
    #[cfg(not(feature = "local-prover"))]
    {
        arkhe_core::formal_proof::PINNED_SPDX_ZK_IMAGE_ID
    }
}

/// Private witness supplied exclusively to the zkVM guest prover.
/// Never transmitted to `ContainmentGate` or included in `LicenseProof`.
#[derive(Debug, Clone)]
pub struct SpdxZkGuestWitness {
    pub input: LicenseInput,
    pub sbom_issuer_signature_hex: String,
    pub policy_registry: SignedLicensePolicyRegistry,
    /// Optional 32-byte blinding salt retained for caller compatibility.
    pub blinding_salt: [u8; 32],
}

/// Execute the `arkhe/spdx23-obligations/v2-zk` RISC Zero zkVM guest ELF over
/// a private witness and emit a real cryptographic STARK `ZkSpdxReceipt`.
///
/// NOTE: Proving runs the RISC Zero STARK prover over the compiled RISC-V ELF
/// and should be invoked asynchronously off the synchronous `arkhe-kernel`
/// admission path.
pub fn prove_spdx_zk(
    witness: &SpdxZkGuestWitness,
    policy: &LicensePolicy,
) -> Result<ZkSpdxReceipt, &'static str> {
    // 1. Pre-flight bounds and policy checks before spawning zkVM proving cycles.
    if witness.input.spdx_json.len() > MAX_SBOM_BYTES
        || witness.input.artifact.len() > MAX_ARTIFACT_BYTES
        || witness.input.artifact.is_empty()
    {
        return Err("ZK license witness outside strict size caps");
    }
    if policy.version != 1 || !policy.require_zk {
        return Err("policy does not enable ZK SPDX proving");
    }
    let zk_cfg = policy
        .zk_config
        .as_ref()
        .ok_or("missing pinned ZkLicenseConfig in policy")?;
    let image_id = guest_image_id();
    if !bool::from(zk_cfg.pinned_image_id.ct_eq(&image_id)) {
        return Err("policy pins a different zkVM guest image ID");
    }

    // Fast-fail pre-flight check using the exact same guest evaluation logic so
    // invalid witnesses fail immediately without consuming STARK proving cycles.
    let guest_input = SpdxZkGuestInput {
        guest_image_id: image_id,
        input: witness.input.clone(),
        sbom_issuer_signature_hex: witness.sbom_issuer_signature_hex.clone(),
        policy_registry: witness.policy_registry.clone(),
        policy: policy.clone(),
    };
    let expected_public_inputs = arkhe_spdx_eval::execute_spdx_zk_guest(&guest_input)?;

    #[cfg(not(feature = "local-prover"))]
    {
        let _ = expected_public_inputs;
        Err("local-prover feature disabled in arkhe-spdx-prover")
    }

    #[cfg(feature = "local-prover")]
    {
        use risc0_zkvm::{ExecutorEnv, LocalProver, Prover};

        // 2. Encode private witness frame and execute the real RISC Zero STARK prover.
        let encoded_input = arkhe_spdx_eval::encode_guest_input(&guest_input)?;
        let input_len = u32::try_from(encoded_input.len())
            .map_err(|_| "ZK guest input exceeds u32 frame cap")?;
        let env = ExecutorEnv::builder()
            .segment_limit_po2(18)
            .write_slice(&input_len.to_le_bytes())
            .write_slice(&encoded_input)
            .build()
            .map_err(|_| "failed to build RISC Zero ExecutorEnv")?;

        let prover = LocalProver::new("arkhe-spdx-zk-prover");
        let prove_info = prover
            .prove(env, guest_program_binary())
            .map_err(|_| "RISC Zero zkVM proving failed")?;
        let risc0_receipt = prove_info.receipt;

        let journal_bytes = risc0_receipt.journal.bytes;
        let public_inputs: ZkSpdxPublicInputs = postcard::from_bytes(&journal_bytes)
            .map_err(|_| "failed to decode zkVM public journal")?;
        if public_inputs != expected_public_inputs {
            return Err("zkVM guest journal diverged from expected public inputs");
        }
        let seal_bytes = postcard::to_allocvec(&risc0_receipt.inner)
            .map_err(|_| "failed to serialize RISC Zero receipt seal")?;
        let journal_digest = public_inputs.digest();

        Ok(ZkSpdxReceipt {
            guest_image_id: image_id,
            public_inputs,
            journal_digest,
            journal_bytes,
            seal_bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_core::formal_proof::ZkLicenseConfig;
    #[cfg(feature = "local-prover")]
    use arkhe_core::formal_proof::{LicenseOutput, LicenseProof};
    #[cfg(feature = "local-prover")]
    use arkhe_core::work::{
        ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType,
    };
    #[cfg(feature = "local-prover")]
    use arkhe_core::worker::{CognitiveOperation, WorkerExecutionRecord};
    #[cfg(feature = "local-prover")]
    use arkhe_core::Digest32;
    use arkhe_verify_core::hash::sha256;
    #[cfg(feature = "local-prover")]
    use arkhe_verify_core::license::verify;
    use arkhe_verify_core::spdx_zk;
    use ed25519_dalek::SigningKey;
    #[cfg(feature = "local-prover")]
    use risc0_zkvm::{Executor, ExecutorEnv, LocalProver};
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
        sign_policy_registry(unsigned, gov_key)
    }

    #[test]
    fn guest_image_id_matches_pinned_and_executes_deterministically() {
        let img = guest_image_id();
        assert_eq!(
            img,
            arkhe_core::formal_proof::PINNED_SPDX_ZK_IMAGE_ID,
            "compiled guest ELF image ID {} diverged from PINNED_SPDX_ZK_IMAGE_ID",
            hex::encode(img)
        );
        assert_eq!(
            img,
            spdx_zk::guest_image_id(),
            "arkhe-verify-core::spdx_zk::guest_image_id must match compiled guest ELF image ID"
        );

        let gov_key = SigningKey::from_bytes(&[41u8; 32]);
        let issuer_key = SigningKey::from_bytes(&[42u8; 32]);
        let registry = sign_policy_registry(
            SignedLicensePolicyRegistry {
                version: 1,
                registry_id: "diag".into(),
                obligations: BTreeMap::from([("MIT".into(), BTreeSet::from(["attr".into()]))]),
                permitted_obligations: BTreeSet::from(["attr".into()]),
                governance_public_key: [0u8; 32],
                signature_hex: String::new(),
            },
            &gov_key,
        );
        let policy = LicensePolicy {
            version: 1,
            obligations: registry.obligations.clone(),
            permitted_obligations: registry.permitted_obligations.clone(),
            require_zk: true,
            zk_config: Some(ZkLicenseConfig::with_pinned_guest(
                issuer_key.verifying_key().to_bytes(),
                gov_key.verifying_key().to_bytes(),
                registry.digest(),
            )),
            require_tee: false,
            tee_config: None,
            trusted_sbom_issuers: BTreeMap::new(),
            sbom_issuer_threshold: 1,
            sigstore_oidc_policy: None,
        };
        let artifact = b"diag-artifact".to_vec();
        let checksum = hex::encode(sha256(&artifact));
        let spdx_json = serde_json::json!({
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "diag",
            "documentNamespace": "https://example.org/spdx/diag",
            "creationInfo": {"creators": ["Tool: diag"], "created": "2026-01-01T00:00:00Z"},
            "documentDescribes": ["SPDXRef-root"],
            "packages": [{
                "SPDXID": "SPDXRef-root",
                "name": "diag",
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": false,
                "licenseConcluded": "MIT",
                "licenseDeclared": "MIT",
                "copyrightText": "Copyright 2026",
                "checksums": [{"algorithm": "SHA256", "checksumValue": checksum}]
            }]
        })
        .to_string();
        let input = LicenseInput {
            spdx_json,
            artifact,
            sbom_signatures: vec![],
        };
        let guest_input = SpdxZkGuestInput {
            guest_image_id: img,
            sbom_issuer_signature_hex: sign_sbom_digest(input.sbom_digest(), &issuer_key),
            input,
            policy_registry: registry,
            policy,
        };
        let encoded = arkhe_spdx_eval::encode_guest_input(&guest_input).unwrap();
        #[cfg(not(feature = "local-prover"))]
        {
            assert!(!encoded.is_empty());
        }
        #[cfg(feature = "local-prover")]
        {
            let len = u32::try_from(encoded.len()).unwrap();
            let env = ExecutorEnv::builder()
                .write_slice(&len.to_le_bytes())
                .write_slice(&encoded)
                .build()
                .unwrap();
            let session = LocalProver::new("diag")
                .execute(env, guest_program_binary())
                .expect("guest execution must succeed");
            let public_inputs: ZkSpdxPublicInputs = postcard::from_bytes(&session.journal.bytes)
                .expect("guest journal must decode as ZkSpdxPublicInputs");
            assert!(public_inputs.compatible);
            assert_eq!(public_inputs.guest_image_id, img);
            assert_eq!(public_inputs.checker, CHECKER_ZK);
        }
    }

    #[cfg(feature = "local-prover")]
    #[test]
    #[ignore = "full RISC Zero STARK proof generation is compute-intensive; run with --ignored"]
    fn zk_spdx_proving_and_verification_succeeds_without_disclosing_sbom() {
        let gov_key = SigningKey::from_bytes(&[41u8; 32]);
        let issuer_key = SigningKey::from_bytes(&[42u8; 32]);
        let registry = governance_registry(&gov_key);

        let policy = LicensePolicy {
            version: 1,
            obligations: registry.obligations.clone(),
            permitted_obligations: registry.permitted_obligations.clone(),
            require_zk: true,
            zk_config: Some(ZkLicenseConfig {
                pinned_image_id: guest_image_id(),
                sbom_issuer_public_key: issuer_key.verifying_key().to_bytes(),
                governance_public_key: gov_key.verifying_key().to_bytes(),
                policy_registry_digest: registry.digest(),
            }),
            require_tee: false,
            tee_config: None,
            trusted_sbom_issuers: BTreeMap::new(),
            sbom_issuer_threshold: 1,
            sigstore_oidc_policy: None,
        };

        let artifact = b"confidential-release-binary-v2".to_vec();
        let input = LicenseInput {
            spdx_json: sample_spdx(&artifact, "MIT AND Apache-2.0"),
            artifact,
            sbom_signatures: vec![],
        };
        let sbom_sig = sign_sbom_digest(input.sbom_digest(), &issuer_key);
        let witness = SpdxZkGuestWitness {
            input: input.clone(),
            sbom_issuer_signature_hex: sbom_sig,
            policy_registry: registry,
            blinding_salt: [0x5Au8; 32],
        };

        let receipt = prove_spdx_zk(&witness, &policy).unwrap();
        let output = LicenseOutput {
            compatible: true,
            sbom_digest: input.sbom_digest(),
            artifact_digest: input.artifact_digest(),
        };
        let policy_digest = Digest32([7u8; 32]);
        let worker = WorkerExecutionRecord {
            classification: None,
            operation: Some(CognitiveOperation::Analyze),
            module_id: "spdx-zk-prover".into(),
            module_version: "2".into(),
            input_digest: receipt.journal_digest,
            output_digest: output.digest(),
            evidence_refs: vec![output.sbom_digest],
            confidence_bps: None,
            uncertainty_note: None,
            execution_id: "zk-spdx-1".into(),
        };
        let intent = WorkIntent {
            requested_by: "supplier".into(),
            intent_type: WorkIntentType::ApproveExpense,
            target: output.artifact_digest,
            parameters_digest: output.digest(),
            context: vec![
                ContextEntry {
                    kind: ContextKind::SourceReport,
                    hash: receipt.journal_digest,
                },
                ContextEntry {
                    kind: ContextKind::AnalysisRecord,
                    hash: worker.digest(),
                },
            ],
            context_refs: vec![],
            request_identity: RequestIdentity::new(b"zk-spdx-1"),
            claimed_created_at: 0,
        };
        let proof = LicenseProof {
            checker: CHECKER_ZK.into(),
            policy_digest,
            spec_digest: policy.digest(),
            intent_digest: intent.digest(),
            worker_digest: worker.digest(),
            input: None,
            output,
            zk_receipt: Some(receipt),
            tee_receipt: None,
        };

        // Ensure serialized proof does NOT leak raw SBOM or artifact contents.
        let serialized = serde_json::to_string(&proof).unwrap();
        assert!(!serialized.contains("confidential-supply-chain-sbom"));
        assert!(!serialized.contains("proprietary-artifact"));
        assert!(!serialized.contains("confidential-release-binary-v2"));

        // Valid real RISC Zero STARK receipt verifies.
        verify(&proof, &policy, policy_digest, &intent, &worker).unwrap();

        // Reject if raw input is attached in ZK mode.
        let mut leaky = proof.clone();
        leaky.input = Some(input);
        assert!(verify(&leaky, &policy, policy_digest, &intent, &worker).is_err());

        // Reject unpinned guest image ID.
        let mut wrong_image = proof.clone();
        wrong_image.zk_receipt.as_mut().unwrap().guest_image_id[0] ^= 1;
        assert!(verify(&wrong_image, &policy, policy_digest, &intent, &worker).is_err());

        // Reject tampered public inputs.
        let mut tampered_pub = proof.clone();
        tampered_pub
            .zk_receipt
            .as_mut()
            .unwrap()
            .public_inputs
            .sbom_digest
            .0[0] ^= 1;
        assert!(verify(&tampered_pub, &policy, policy_digest, &intent, &worker).is_err());

        // Reject tampered journal bytes.
        let mut tampered_journal = proof.clone();
        tampered_journal.zk_receipt.as_mut().unwrap().journal_bytes[0] ^= 0xFF;
        assert!(verify(&tampered_journal, &policy, policy_digest, &intent, &worker).is_err());

        // Reject tampered STARK seal bytes.
        let mut tampered_seal = proof.clone();
        tampered_seal.zk_receipt.as_mut().unwrap().seal_bytes[0] ^= 0xFF;
        assert!(verify(&tampered_seal, &policy, policy_digest, &intent, &worker).is_err());
    }

    #[test]
    fn zk_prover_enforces_size_caps_and_rejects_disallowed_licenses() {
        let gov_key = SigningKey::from_bytes(&[41u8; 32]);
        let issuer_key = SigningKey::from_bytes(&[42u8; 32]);
        let registry = governance_registry(&gov_key);
        let policy = LicensePolicy {
            version: 1,
            obligations: registry.obligations.clone(),
            permitted_obligations: registry.permitted_obligations.clone(),
            require_zk: true,
            zk_config: Some(ZkLicenseConfig {
                pinned_image_id: guest_image_id(),
                sbom_issuer_public_key: issuer_key.verifying_key().to_bytes(),
                governance_public_key: gov_key.verifying_key().to_bytes(),
                policy_registry_digest: registry.digest(),
            }),
            require_tee: false,
            tee_config: None,
            trusted_sbom_issuers: BTreeMap::new(),
            sbom_issuer_threshold: 1,
            sigstore_oidc_policy: None,
        };

        // Oversized SBOM (> MAX_SBOM_BYTES) rejected before proving.
        let big_sbom = LicenseInput {
            spdx_json: "x".repeat(MAX_SBOM_BYTES + 1),
            artifact: b"ok".to_vec(),
            sbom_signatures: vec![],
        };
        let witness = SpdxZkGuestWitness {
            sbom_issuer_signature_hex: sign_sbom_digest(big_sbom.sbom_digest(), &issuer_key),
            input: big_sbom,
            policy_registry: registry.clone(),
            blinding_salt: [1u8; 32],
        };
        assert!(prove_spdx_zk(&witness, &policy).is_err());

        // Disallowed license (GPL-3.0-only requires "source" which is not permitted) rejected.
        let artifact = b"gpl-artifact".to_vec();
        let gpl_input = LicenseInput {
            spdx_json: sample_spdx(&artifact, "GPL-3.0-only"),
            artifact,
            sbom_signatures: vec![],
        };
        let witness = SpdxZkGuestWitness {
            sbom_issuer_signature_hex: sign_sbom_digest(gpl_input.sbom_digest(), &issuer_key),
            input: gpl_input,
            policy_registry: registry,
            blinding_salt: [2u8; 32],
        };
        assert!(prove_spdx_zk(&witness, &policy).is_err());
    }
}
