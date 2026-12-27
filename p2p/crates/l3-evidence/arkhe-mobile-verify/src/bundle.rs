use arkhe_afir::{AfirReceipt, AfirVerifier};
use arkhe_core::Digest32;
use arkhe_crypto::MlDsa65PublicKey;
use arkhe_mobile_mmr::{CheckpointTrustRoot, LocalMmr, MmrProof, SealedCheckpoint};
use arkhe_mobile_wer::{MobileWER, TitanM2AttestationBinding, TitanM2Policy};
use arkhe_spice::{
    verify_tdx_quote_offline, EmbeddedDcapCollateral, TcbPolicy, TdxMeasurementAllowlist, TeeQuote,
    ZkmlProof, ZkmlVerifier,
};
use serde::{Deserialize, Serialize};

/// External trust root supplied by an offline auditor or verifier.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfflineTrustRoot {
    pub checkpoint_trust_root: CheckpointTrustRoot,
    pub trusted_afir_keys: Vec<MlDsa65PublicKey>,
    pub require_afir_provenance: bool,
    /// Política X.509 KeyMint / Titan M2 com certificados raiz confiáveis.
    #[serde(default)]
    pub titan_m2_policy: TitanM2Policy,
    /// Exige presença e verificação criptográfica de cotação Intel TDX no bundle.
    #[serde(default)]
    pub require_tee_attestation: bool,
    /// Lista de permissões de medições TDX (`MRTD` e `RTMR0..3`). Falha fechada quando vazia.
    #[serde(default)]
    pub tee_measurement_allowlist: TdxMeasurementAllowlist,
    /// Política de status TCB e avisos Intel DCAP.
    #[serde(default)]
    pub tee_tcb_policy: TcbPolicy,
    /// Exige presença e verificação criptográfica de prova ZKML no bundle.
    #[serde(default)]
    pub require_zkml_proof: bool,
    /// Timestamp determinístico confiável (em segundos Unix) obrigatório para verificação DCAP offline (falha fechada quando ausente).
    #[serde(default)]
    pub verification_time_unix_secs: Option<u64>,
}

/// Alias canônico para a raiz de confiança externa fornecida pelo host ao verificador offline.
pub type TrustedVerifyKeys = OfflineTrustRoot;

impl OfflineTrustRoot {
    /// Strict policy: requires pinned checkpoint keys AND a valid AFiR receipt from a pinned key.
    pub fn strict(
        trusted_strongbox_pqc_keys: Vec<MlDsa65PublicKey>,
        trusted_tee_ed25519_keys: Vec<[u8; 32]>,
        trusted_afir_keys: Vec<MlDsa65PublicKey>,
    ) -> Self {
        Self {
            checkpoint_trust_root: CheckpointTrustRoot {
                trusted_strongbox_pqc_keys,
                trusted_tee_ed25519_keys,
            },
            trusted_afir_keys,
            require_afir_provenance: true,
            titan_m2_policy: TitanM2Policy::default(),
            require_tee_attestation: false,
            tee_measurement_allowlist: TdxMeasurementAllowlist::default(),
            tee_tcb_policy: TcbPolicy::strict(),
            require_zkml_proof: false,
            verification_time_unix_secs: None,
        }
    }

    /// Policy for bundles without inference receipts (still enforces pinned checkpoint keys).
    pub fn without_required_afir(
        trusted_strongbox_pqc_keys: Vec<MlDsa65PublicKey>,
        trusted_tee_ed25519_keys: Vec<[u8; 32]>,
        trusted_afir_keys: Vec<MlDsa65PublicKey>,
    ) -> Self {
        Self {
            checkpoint_trust_root: CheckpointTrustRoot {
                trusted_strongbox_pqc_keys,
                trusted_tee_ed25519_keys,
            },
            trusted_afir_keys,
            require_afir_provenance: false,
            titan_m2_policy: TitanM2Policy::default(),
            require_tee_attestation: false,
            tee_measurement_allowlist: TdxMeasurementAllowlist::default(),
            tee_tcb_policy: TcbPolicy::strict(),
            require_zkml_proof: false,
            verification_time_unix_secs: None,
        }
    }

    pub fn with_titan_m2_roots(mut self, trusted_root_certs_der: Vec<Vec<u8>>) -> Self {
        self.titan_m2_policy = TitanM2Policy::strict(trusted_root_certs_der);
        self
    }

    pub fn with_titan_m2_policy(mut self, policy: TitanM2Policy) -> Self {
        self.titan_m2_policy = policy;
        self
    }

    pub fn with_tee_policy(
        mut self,
        require_tee_attestation: bool,
        allowlist: TdxMeasurementAllowlist,
        tcb_policy: TcbPolicy,
    ) -> Self {
        self.require_tee_attestation = require_tee_attestation;
        self.tee_measurement_allowlist = allowlist;
        self.tee_tcb_policy = tcb_policy;
        self
    }

    pub fn with_zkml_required(mut self, require_zkml_proof: bool) -> Self {
        self.require_zkml_proof = require_zkml_proof;
        self
    }

    pub fn with_verification_time(mut self, unix_secs: u64) -> Self {
        self.verification_time_unix_secs = Some(unix_secs);
        self
    }
}

/// OfflineVerificationBundle: allows any 3rd party (auditor, regulator, peer agent)
/// to verify offline without querying any central server:
/// 1. MMR consistency and append-only property (history has not been rewritten)
/// 2. Valid AFiR receipt for inference provenance (bound to input_digest, output_digest, inference_root)
/// 3. Titan M2 X.509 KeyMint attestation chain verifying device and app integrity
/// 4. Optional Intel TDX quote + embedded DCAP collateral
/// 5. Optional ZKML proof (fail-closed unless a backend feature is active)
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfflineVerificationBundle {
    pub wer: MobileWER,
    pub mmr_proof: MmrProof,
    pub sealed_checkpoint: SealedCheckpoint,
    pub afir_receipt: Option<AfirReceipt>,
    pub titan_m2_attestation_blob: Vec<u8>,
    pub first_wer_nonce: u64,
    pub app_measurement: Digest32,
    #[serde(default)]
    pub tee_quote: Option<TeeQuote>,
    #[serde(default)]
    pub dcap_collateral: Option<EmbeddedDcapCollateral>,
    #[serde(default)]
    pub zkml_proof: Option<ZkmlProof>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationReport {
    pub wer_hash: Digest32,
    pub mmr_inclusion_valid: bool,
    pub checkpoint_signature_valid: bool,
    pub afir_provenance_valid: bool,
    pub input_digest_valid: bool,
    pub output_digest_valid: bool,
    pub inference_root_valid: bool,
    pub tee_attestation_valid: bool,
    pub zkml_proof_valid: bool,
    pub hardware_binding_valid: bool,
    pub overall_valid: bool,
}

pub struct OfflineBundleVerifier;

impl OfflineBundleVerifier {
    pub fn verify_bundle(
        bundle: &OfflineVerificationBundle,
        trust_root: &OfflineTrustRoot,
    ) -> VerificationReport {
        let zkml_verifier = ZkmlVerifier::new();
        Self::verify_bundle_with_zkml(bundle, trust_root, &zkml_verifier)
    }

    /// Verifica um bundle offline injetando um [`arkhe_spice_halo2::Halo2ZkmlBackend`] configurado
    /// com SRS de cerimônia verificado e registro de artefatos de modelo.
    #[cfg(feature = "zkml-halo2")]
    pub fn verify_bundle_with_halo2(
        bundle: &OfflineVerificationBundle,
        trust_root: &OfflineTrustRoot,
        halo2_backend: &arkhe_spice_halo2::Halo2ZkmlBackend,
    ) -> VerificationReport {
        let zkml_verifier = ZkmlVerifier::with_backend(halo2_backend.clone());
        Self::verify_bundle_with_zkml(bundle, trust_root, &zkml_verifier)
    }

    pub fn verify_bundle_with_zkml(
        bundle: &OfflineVerificationBundle,
        trust_root: &OfflineTrustRoot,
        zkml_verifier: &ZkmlVerifier,
    ) -> VerificationReport {
        let (wer_hash, wer_hash_valid) = match bundle.wer.compute_hash() {
            Ok(h) => (h, true),
            Err(_) => (Digest32::ZERO, false),
        };

        // 1. Verify MMR inclusion against checkpoint bagged peak
        let mmr_inclusion_valid = wer_hash_valid
            && bundle.mmr_proof.profile == arkhe_mobile_mmr::PROFILE_ID
            && LocalMmr::verify_inclusion(&wer_hash, &bundle.mmr_proof)
            && bundle.mmr_proof.bagged_peak_hash == bundle.sealed_checkpoint.bagged_peak_hash
            && bundle.mmr_proof.total_leaves == bundle.sealed_checkpoint.total_leaves;

        // 2. Verify checkpoint signature against external trust root (StrongBox ML-DSA-65 + TEE Ed25519)
        let checkpoint_signature_valid = bundle
            .sealed_checkpoint
            .verify(&trust_root.checkpoint_trust_root)
            .is_ok();

        // 3. Verify Titan M2 X.509 KeyMint certificate chain, attestationChallenge, and device hash binding
        let hardware_binding_valid = TitanM2AttestationBinding::verify_binding(
            &bundle.wer.device_attestation_hash,
            &bundle.titan_m2_attestation_blob,
            bundle.first_wer_nonce,
            &bundle.app_measurement,
            &trust_root.titan_m2_policy,
        );

        // 4. Verify AFiR receipt against pinned AFiR keys and full input/output/inference_root bindings
        let (afir_provenance_valid, input_digest_valid, output_digest_valid, inference_root_valid) =
            if let Some(ref receipt) = bundle.afir_receipt {
                let input_ok = receipt.input_digest == bundle.wer.input_digest;
                let output_ok = receipt.output_digest == bundle.wer.output_digest;
                let root_ok = bundle.wer.evidence_refs.contains(&receipt.inference_root);
                let sig_ok =
                    AfirVerifier::verify_offline(receipt, &trust_root.trusted_afir_keys).is_ok();
                (
                    sig_ok && input_ok && output_ok && root_ok,
                    input_ok,
                    output_ok,
                    root_ok,
                )
            } else {
                let ok = !trust_root.require_afir_provenance;
                (ok, ok, ok, ok)
            };

        // 5. Verify Intel TDX quote + embedded DCAP collateral offline (fail-closed)
        let tee_attestation_valid = if let Some(ref quote) = bundle.tee_quote {
            let expected_root = if let Some(ref receipt) = bundle.afir_receipt {
                if quote.report_data != receipt.inference_root
                    || !bundle.wer.evidence_refs.contains(&receipt.inference_root)
                {
                    None
                } else {
                    Some(receipt.inference_root)
                }
            } else if bundle.wer.evidence_refs.contains(&quote.report_data) {
                Some(quote.report_data)
            } else {
                None
            };

            match (
                expected_root,
                bundle.dcap_collateral.as_ref(),
                trust_root.verification_time_unix_secs,
            ) {
                (Some(root), Some(collateral), Some(now_secs)) => verify_tdx_quote_offline(
                    quote,
                    collateral,
                    &root,
                    &trust_root.tee_measurement_allowlist,
                    &trust_root.tee_tcb_policy,
                    now_secs,
                )
                .is_ok(),
                _ => false,
            }
        } else {
            !trust_root.require_tee_attestation
        };

        // 6. Verify ZKML proof (fail-closed by default unless pluggable backend accepts)
        let zkml_proof_valid = if let Some(ref zkml_proof) = bundle.zkml_proof {
            zkml_verifier
                .verify(
                    zkml_proof,
                    &bundle.wer.input_digest,
                    &bundle.wer.output_digest,
                )
                .is_ok()
        } else {
            !trust_root.require_zkml_proof
        };

        let overall_valid = mmr_inclusion_valid
            && checkpoint_signature_valid
            && hardware_binding_valid
            && afir_provenance_valid
            && tee_attestation_valid
            && zkml_proof_valid;

        VerificationReport {
            wer_hash,
            mmr_inclusion_valid,
            checkpoint_signature_valid,
            afir_provenance_valid,
            input_digest_valid,
            output_digest_valid,
            inference_root_valid,
            tee_attestation_valid,
            zkml_proof_valid,
            hardware_binding_valid,
            overall_valid,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_afir::AfirSigner;
    use arkhe_crypto::MlDsa65KeyPair;
    use arkhe_mobile_mmr::StrongBoxKeyStore;
    use arkhe_mobile_wer::{build_keymint_attestation_chain, MobileAction, MOBILE_WER_VERSION};
    use arkhe_spice::{AllowedTdxMeasurement, Digest48, INTEL_TDX_VENDOR};

    #[test]
    fn test_offline_bundle_verification_with_trust_root() {
        let keystore = StrongBoxKeyStore::init_keystore();
        let nonce = 12345u64;
        let app_meas = arkhe_core::hash_blake3(b"app_apk_hash");
        let challenge = TitanM2AttestationBinding::compute_attestation_challenge(nonce, &app_meas);
        let (attestation_blob, titan_root_cert) =
            build_keymint_attestation_chain(b"test-device", &challenge, b"boot-key", true, 0);
        let dev_hash = TitanM2AttestationBinding::compute_device_attestation_hash(
            &attestation_blob,
            nonce,
            &app_meas,
        );

        let input_d = arkhe_core::hash_blake3(b"user_prompt");
        let output_d = arkhe_core::hash_blake3(b"agent_reply");
        let inference_root = arkhe_core::hash_blake3(b"root");

        // AFiR receipt
        let afir_key = MlDsa65KeyPair::generate();
        let afir_pub = afir_key.public.clone();
        let signer = AfirSigner::new(afir_key);
        let receipt = signer
            .issue_receipt(
                "sess-1",
                1,
                1770000000,
                [0x2A; 16],
                "bafk2-blake3-llama",
                input_d,
                output_d,
                inference_root,
            )
            .unwrap();

        let wer = MobileWER {
            version: MOBILE_WER_VERSION,
            device_attestation_hash: dev_hash,
            app_id: arkhe_core::hash_blake3(b"arkhe.mobile"),
            action: MobileAction::InferenceExecution {
                model_name: "llama3".into(),
                token_count: 64,
            },
            input_digest: input_d,
            output_digest: output_d,
            policy_digest: arkhe_core::hash_blake3(b"policy"),
            performed_at: 1770000000,
            evidence_refs: vec![inference_root],
        };

        let mut mmr = LocalMmr::new();
        let wer_hash = wer.compute_hash().unwrap();
        let idx = mmr.append_leaf(wer_hash);

        let mmr_proof = mmr.generate_inclusion_proof(idx).unwrap();
        let checkpoint = SealedCheckpoint::create_and_seal(
            1,
            &mmr,
            1770000000,
            keystore.strongbox_pqc(),
            keystore.tee_ed25519(),
        );

        let bundle = OfflineVerificationBundle {
            wer,
            mmr_proof,
            sealed_checkpoint: checkpoint,
            afir_receipt: Some(receipt),
            titan_m2_attestation_blob: attestation_blob,
            first_wer_nonce: nonce,
            app_measurement: app_meas,
            tee_quote: None,
            dcap_collateral: None,
            zkml_proof: None,
        };

        let trust_root = OfflineTrustRoot::strict(
            vec![keystore.strongbox_pqc().public.clone()],
            vec![keystore.tee_ed25519().verifying_key().to_bytes()],
            vec![afir_pub],
        )
        .with_titan_m2_roots(vec![titan_root_cert]);

        let report = OfflineBundleVerifier::verify_bundle(&bundle, &trust_root);
        assert!(report.overall_valid);
        assert!(report.mmr_inclusion_valid);
        assert!(report.checkpoint_signature_valid);
        assert!(report.hardware_binding_valid);
        assert!(report.afir_provenance_valid);
        assert!(report.tee_attestation_valid);
        assert!(report.zkml_proof_valid);

        // Input digest substitution MUST be rejected
        let substituted_receipt = signer
            .issue_receipt(
                "sess-1",
                2,
                1770000000,
                [0x2B; 16],
                "bafk2-blake3-llama",
                arkhe_core::hash_blake3(b"different_prompt"),
                output_d,
                inference_root,
            )
            .unwrap();
        let mut sub_input_bundle = bundle.clone();
        sub_input_bundle.afir_receipt = Some(substituted_receipt);
        let sub_input_report = OfflineBundleVerifier::verify_bundle(&sub_input_bundle, &trust_root);
        assert!(!sub_input_report.overall_valid);
        assert!(!sub_input_report.afir_provenance_valid);

        // TeeQuote with report_data != receipt.inference_root MUST be rejected
        let mut bad_tee_bundle = bundle.clone();
        bad_tee_bundle.tee_quote = Some(TeeQuote {
            vendor: INTEL_TDX_VENDOR.into(),
            enclave_measurement: Digest32::ZERO,
            report_data: arkhe_core::hash_blake3(b"wrong_root"),
            raw_quote: b"forged-quote".to_vec(),
        });
        let tee_trust = trust_root.clone().with_tee_policy(
            true,
            TdxMeasurementAllowlist::new(vec![AllowedTdxMeasurement::exact(
                Digest48::from([0xAA; 48]),
                [Digest48::from([0x11; 48]); 4],
            )]),
            TcbPolicy::strict(),
        );
        let bad_tee_report = OfflineBundleVerifier::verify_bundle(&bad_tee_bundle, &tee_trust);
        assert!(!bad_tee_report.overall_valid);
        assert!(!bad_tee_report.tee_attestation_valid);

        // Self-signed bundle whose keys are absent from trust root MUST be rejected
        let empty_trust_root = OfflineTrustRoot::strict(vec![], vec![], vec![]);
        let untrusted_report = OfflineBundleVerifier::verify_bundle(&bundle, &empty_trust_root);
        assert!(!untrusted_report.overall_valid);
        assert!(!untrusted_report.checkpoint_signature_valid);
        assert!(!untrusted_report.afir_provenance_valid);
        assert!(!untrusted_report.hardware_binding_valid);

        // Absent afir_receipt under strict provenance policy MUST fail closed
        let mut no_afir_bundle = bundle.clone();
        no_afir_bundle.afir_receipt = None;
        let strict_no_afir_report =
            OfflineBundleVerifier::verify_bundle(&no_afir_bundle, &trust_root);
        assert!(!strict_no_afir_report.overall_valid);
        assert!(!strict_no_afir_report.afir_provenance_valid);

        // Forged out-of-bounds leaf_index MUST NOT panic and MUST fail closed
        let mut forged_index_bundle = bundle.clone();
        forged_index_bundle.mmr_proof.leaf_index = usize::MAX;
        let forged_index_report =
            OfflineBundleVerifier::verify_bundle(&forged_index_bundle, &trust_root);
        assert!(!forged_index_report.overall_valid);
        assert!(!forged_index_report.mmr_inclusion_valid);

        // Forged oversized siblings/directions MUST NOT panic and MUST fail closed
        let mut forged_siblings_bundle = bundle.clone();
        forged_siblings_bundle.mmr_proof.siblings = vec![Digest32::ZERO; 512];
        forged_siblings_bundle.mmr_proof.directions = vec!["right".into(); 512];
        let forged_siblings_report =
            OfflineBundleVerifier::verify_bundle(&forged_siblings_bundle, &trust_root);
        assert!(!forged_siblings_report.overall_valid);
        assert!(!forged_siblings_report.mmr_inclusion_valid);

        // Mismatched siblings vs directions length MUST NOT panic and MUST fail closed
        let mut mismatched_len_bundle = bundle.clone();
        mismatched_len_bundle.mmr_proof.siblings = vec![Digest32::ZERO; 3];
        mismatched_len_bundle.mmr_proof.directions = vec![];
        let mismatched_len_report =
            OfflineBundleVerifier::verify_bundle(&mismatched_len_bundle, &trust_root);
        assert!(!mismatched_len_report.overall_valid);
        assert!(!mismatched_len_report.mmr_inclusion_valid);

        // Zero total_leaves MUST NOT panic and MUST fail closed
        let mut zero_leaves_bundle = bundle.clone();
        zero_leaves_bundle.mmr_proof.total_leaves = 0;
        let zero_leaves_report =
            OfflineBundleVerifier::verify_bundle(&zero_leaves_bundle, &trust_root);
        assert!(!zero_leaves_report.overall_valid);
        assert!(!zero_leaves_report.mmr_inclusion_valid);

        // Self-signed AFiR receipt from an untrusted worker key MUST be rejected
        let attacker_signer = AfirSigner::new(MlDsa65KeyPair::generate());
        let attacker_receipt = attacker_signer
            .issue_receipt(
                "sess-1",
                1,
                1770000000,
                [0x3B; 16],
                "bafk2-blake3-llama",
                input_d,
                output_d,
                inference_root,
            )
            .unwrap();
        let mut untrusted_afir_bundle = bundle.clone();
        untrusted_afir_bundle.afir_receipt = Some(attacker_receipt);
        let untrusted_afir_report =
            OfflineBundleVerifier::verify_bundle(&untrusted_afir_bundle, &trust_root);
        assert!(!untrusted_afir_report.overall_valid);
        assert!(!untrusted_afir_report.afir_provenance_valid);

        // Zero-nonce AFiR receipt MUST be rejected
        let mut zero_nonce_bundle = bundle.clone();
        zero_nonce_bundle.afir_receipt.as_mut().unwrap().nonce = [0u8; 16];
        let zero_nonce_report =
            OfflineBundleVerifier::verify_bundle(&zero_nonce_bundle, &trust_root);
        assert!(!zero_nonce_report.overall_valid);
        assert!(!zero_nonce_report.afir_provenance_valid);

        // Mismatched checkpoint keys MUST be rejected
        let other_keystore = StrongBoxKeyStore::init_keystore();
        let wrong_checkpoint_root = OfflineTrustRoot::strict(
            vec![other_keystore.strongbox_pqc().public.clone()],
            vec![other_keystore.tee_ed25519().verifying_key().to_bytes()],
            trust_root.trusted_afir_keys.clone(),
        )
        .with_titan_m2_policy(trust_root.titan_m2_policy.clone());
        let wrong_ckpt_report =
            OfflineBundleVerifier::verify_bundle(&bundle, &wrong_checkpoint_root);
        assert!(!wrong_ckpt_report.overall_valid);
        assert!(!wrong_ckpt_report.checkpoint_signature_valid);
    }

    fn build_signed_bundle(
        evidence_refs: Vec<Digest32>,
        include_afir: bool,
    ) -> (OfflineVerificationBundle, OfflineTrustRoot, Digest32) {
        let keystore = StrongBoxKeyStore::init_keystore();
        let nonce = 424242u64;
        let app_meas = arkhe_core::hash_blake3(b"app_apk_hash_regression");
        let challenge = TitanM2AttestationBinding::compute_attestation_challenge(nonce, &app_meas);
        let (attestation_blob, titan_root_cert) =
            build_keymint_attestation_chain(b"test-device", &challenge, b"boot-key", true, 0);
        let dev_hash = TitanM2AttestationBinding::compute_device_attestation_hash(
            &attestation_blob,
            nonce,
            &app_meas,
        );

        let input_d = arkhe_core::hash_blake3(b"regression_prompt");
        let output_d = arkhe_core::hash_blake3(b"regression_reply");
        let inference_root = arkhe_core::hash_blake3(b"regression_root");

        let afir_key = MlDsa65KeyPair::generate();
        let afir_pub = afir_key.public.clone();
        let signer = AfirSigner::new(afir_key);
        let receipt = if include_afir {
            Some(
                signer
                    .issue_receipt(
                        "sess-reg",
                        1,
                        1770000000,
                        [0x4C; 16],
                        "bafk2-blake3-llama",
                        input_d,
                        output_d,
                        inference_root,
                    )
                    .unwrap(),
            )
        } else {
            None
        };

        let wer = MobileWER {
            version: MOBILE_WER_VERSION,
            device_attestation_hash: dev_hash,
            app_id: arkhe_core::hash_blake3(b"arkhe.mobile"),
            action: MobileAction::InferenceExecution {
                model_name: "llama3".into(),
                token_count: 32,
            },
            input_digest: input_d,
            output_digest: output_d,
            policy_digest: arkhe_core::hash_blake3(b"policy"),
            performed_at: 1770000000,
            evidence_refs,
        };

        let mut mmr = LocalMmr::new();
        let wer_hash = wer.compute_hash().unwrap();
        let idx = mmr.append_leaf(wer_hash);
        let mmr_proof = mmr.generate_inclusion_proof(idx).unwrap();
        let checkpoint = SealedCheckpoint::create_and_seal(
            1,
            &mmr,
            1770000000,
            keystore.strongbox_pqc(),
            keystore.tee_ed25519(),
        );

        let bundle = OfflineVerificationBundle {
            wer,
            mmr_proof,
            sealed_checkpoint: checkpoint,
            afir_receipt: receipt,
            titan_m2_attestation_blob: attestation_blob,
            first_wer_nonce: nonce,
            app_measurement: app_meas,
            tee_quote: None,
            dcap_collateral: None,
            zkml_proof: None,
        };

        let trust_root = OfflineTrustRoot::strict(
            vec![keystore.strongbox_pqc().public.clone()],
            vec![keystore.tee_ed25519().verifying_key().to_bytes()],
            vec![afir_pub],
        )
        .with_titan_m2_roots(vec![titan_root_cert]);

        (bundle, trust_root, inference_root)
    }

    fn dummy_collateral() -> EmbeddedDcapCollateral {
        EmbeddedDcapCollateral {
            pck_crl_issuer_chain: "issuer".into(),
            root_ca_crl: vec![1],
            pck_crl: vec![2],
            tcb_info_issuer_chain: "tcb-issuer".into(),
            tcb_info: "{}".into(),
            tcb_info_signature: vec![3],
            qe_identity_issuer_chain: "qe-issuer".into(),
            qe_identity: "{}".into(),
            qe_identity_signature: vec![4],
            pck_certificate_chain: None,
        }
    }

    #[test]
    fn test_empty_evidence_refs_fails_closed_for_afir_and_tee() {
        let (bundle, strict_trust, inference_root) = build_signed_bundle(vec![], true);

        // Strict policy MUST reject empty evidence_refs even when MMR, checkpoint, and AFiR signature are valid
        let report = OfflineBundleVerifier::verify_bundle(&bundle, &strict_trust);
        assert!(report.mmr_inclusion_valid);
        assert!(report.checkpoint_signature_valid);
        assert!(report.hardware_binding_valid);
        assert!(report.input_digest_valid);
        assert!(report.output_digest_valid);
        assert!(!report.inference_root_valid);
        assert!(!report.afir_provenance_valid);
        assert!(!report.overall_valid);

        // Optional AFiR policy MUST still fail closed when an AFiR receipt is present but unbound
        let mut optional_afir_trust = strict_trust.clone();
        optional_afir_trust.require_afir_provenance = false;
        let optional_report = OfflineBundleVerifier::verify_bundle(&bundle, &optional_afir_trust);
        assert!(!optional_report.inference_root_valid);
        assert!(!optional_report.afir_provenance_valid);
        assert!(!optional_report.overall_valid);

        // TEE quote bound to receipt.inference_root MUST also fail closed when evidence_refs is empty
        let mut tee_bundle = bundle;
        tee_bundle.tee_quote = Some(TeeQuote {
            vendor: INTEL_TDX_VENDOR.into(),
            enclave_measurement: Digest32::ZERO,
            report_data: inference_root,
            raw_quote: b"synthetic-quote".to_vec(),
        });
        tee_bundle.dcap_collateral = Some(dummy_collateral());
        let tee_trust = strict_trust
            .with_tee_policy(
                true,
                TdxMeasurementAllowlist::new(vec![AllowedTdxMeasurement::exact(
                    Digest48::from([0xAA; 48]),
                    [Digest48::from([0x11; 48]); 4],
                )]),
                TcbPolicy::strict(),
            )
            .with_verification_time(1770000050);
        let tee_report = OfflineBundleVerifier::verify_bundle(&tee_bundle, &tee_trust);
        assert!(!tee_report.tee_attestation_valid);
        assert!(!tee_report.overall_valid);
    }

    #[test]
    fn test_tdx_quote_without_trusted_verification_time_fails_closed() {
        let inference_root = arkhe_core::hash_blake3(b"regression_root");
        let (mut bundle, strict_trust, _) = build_signed_bundle(vec![inference_root], true);

        bundle.tee_quote = Some(TeeQuote {
            vendor: INTEL_TDX_VENDOR.into(),
            enclave_measurement: Digest32::ZERO,
            report_data: inference_root,
            raw_quote: b"synthetic-quote".to_vec(),
        });
        bundle.dcap_collateral = Some(dummy_collateral());

        // Strict TEE policy with verification_time_unix_secs == None MUST fail closed
        let strict_tee_no_time = strict_trust.clone().with_tee_policy(
            true,
            TdxMeasurementAllowlist::new(vec![AllowedTdxMeasurement::exact(
                Digest48::from([0xAA; 48]),
                [Digest48::from([0x11; 48]); 4],
            )]),
            TcbPolicy::strict(),
        );
        assert!(strict_tee_no_time.verification_time_unix_secs.is_none());
        let strict_report = OfflineBundleVerifier::verify_bundle(&bundle, &strict_tee_no_time);
        assert!(!strict_report.tee_attestation_valid);
        assert!(!strict_report.overall_valid);

        // Optional TEE policy with a present tee_quote and verification_time_unix_secs == None MUST fail closed
        let optional_tee_no_time = strict_trust.with_tee_policy(
            false,
            TdxMeasurementAllowlist::new(vec![AllowedTdxMeasurement::exact(
                Digest48::from([0xAA; 48]),
                [Digest48::from([0x11; 48]); 4],
            )]),
            TcbPolicy::strict(),
        );
        assert!(optional_tee_no_time.verification_time_unix_secs.is_none());
        let optional_report = OfflineBundleVerifier::verify_bundle(&bundle, &optional_tee_no_time);
        assert!(!optional_report.tee_attestation_valid);
        assert!(!optional_report.overall_valid);
    }

    #[test]
    fn test_without_required_afir_and_no_tee_passes_without_verification_time() {
        let (bundle, strict_trust, _) = build_signed_bundle(vec![], false);
        let trust_root = OfflineTrustRoot::without_required_afir(
            strict_trust
                .checkpoint_trust_root
                .trusted_strongbox_pqc_keys,
            strict_trust.checkpoint_trust_root.trusted_tee_ed25519_keys,
            vec![],
        )
        .with_titan_m2_policy(strict_trust.titan_m2_policy);

        assert!(trust_root.verification_time_unix_secs.is_none());
        let report = OfflineBundleVerifier::verify_bundle(&bundle, &trust_root);
        assert!(report.overall_valid);
        assert!(report.afir_provenance_valid);
        assert!(report.tee_attestation_valid);
    }

    #[cfg(feature = "zkml-halo2")]
    #[test]
    fn test_offline_bundle_verifies_real_halo2_kzg_and_fails_closed_by_default() {
        use arkhe_spice_halo2::halo2_axiom::circuit::{Layouter, SimpleFloorPlanner, Value};
        use arkhe_spice_halo2::halo2_axiom::halo2curves::bn256::{Bn256, Fr, G1Affine};
        use arkhe_spice_halo2::halo2_axiom::plonk::{
            create_proof, keygen_pk, keygen_vk, Advice, Circuit, Column, ConstraintSystem,
            Error as PlonkError, Fixed, Instance, Selector,
        };
        use arkhe_spice_halo2::halo2_axiom::poly::kzg::commitment::{
            KZGCommitmentScheme, ParamsKZG,
        };
        use arkhe_spice_halo2::halo2_axiom::poly::kzg::multiopen::ProverSHPLONK;
        use arkhe_spice_halo2::halo2_axiom::poly::Rotation;
        use arkhe_spice_halo2::halo2_axiom::transcript::{
            Blake2bWrite, Challenge255, TranscriptWriterBuffer,
        };
        use arkhe_spice_halo2::halo2_axiom::SerdeFormat;
        use arkhe_spice_halo2::{
            encode_halo2_kzg_v3_proof, halo2_public_instances, Halo2CeremonySrs,
            Halo2ModelArtifact, Halo2ModelRegistry, Halo2VerifiedArtifact, Halo2ZkmlBackend,
        };
        use rand::rngs::StdRng;
        use rand::SeedableRng;

        const K: u32 = 5;

        #[derive(Clone, Debug)]
        struct MobileLinearConfig {
            a: Column<Advice>,
            b: Column<Advice>,
            c: Column<Advice>,
            fixed: Column<Fixed>,
            s_mac: Selector,
            instance: Column<Instance>,
        }

        #[derive(Clone)]
        struct MobileLinearCircuit {
            weight: u64,
            bias: u64,
            x: u64,
        }

        fn pair_digest(lo: u128, hi: u128) -> Digest32 {
            let mut bytes = [0u8; 32];
            bytes[..16].copy_from_slice(&lo.to_le_bytes());
            bytes[16..].copy_from_slice(&hi.to_le_bytes());
            Digest32(bytes)
        }

        impl Circuit<Fr> for MobileLinearCircuit {
            type Config = MobileLinearConfig;
            type FloorPlanner = SimpleFloorPlanner;
            type Params = (u64, u64);

            fn without_witnesses(&self) -> Self {
                Self {
                    weight: self.weight,
                    bias: self.bias,
                    x: 0,
                }
            }

            fn params(&self) -> Self::Params {
                (self.weight, self.bias)
            }

            fn configure_with_params(
                meta: &mut ConstraintSystem<Fr>,
                _params: Self::Params,
            ) -> Self::Config {
                let a = meta.advice_column();
                let b = meta.advice_column();
                let c = meta.advice_column();
                let fixed = meta.fixed_column();
                let instance = meta.instance_column();
                let s_mac = meta.selector();

                meta.enable_equality(a);
                meta.enable_equality(b);
                meta.enable_equality(c);
                meta.enable_equality(fixed);
                meta.enable_equality(instance);

                meta.create_gate("mobile_linear", |meta| {
                    let s = meta.query_selector(s_mac);
                    let a = meta.query_advice(a, Rotation::cur());
                    let b = meta.query_advice(b, Rotation::cur());
                    let c = meta.query_advice(c, Rotation::cur());
                    let w = meta.query_fixed(fixed, Rotation::cur());
                    vec![s * (a * w + b - c)]
                });

                MobileLinearConfig {
                    a,
                    b,
                    c,
                    fixed,
                    s_mac,
                    instance,
                }
            }

            fn configure(meta: &mut ConstraintSystem<Fr>) -> Self::Config {
                Self::configure_with_params(meta, (0, 0))
            }

            fn synthesize(
                &self,
                config: Self::Config,
                mut layouter: impl Layouter<Fr>,
            ) -> Result<(), PlonkError> {
                let cells = layouter.assign_region(
                    || "mobile_linear_layer",
                    |mut region| {
                        let w = Fr::from(self.weight);
                        let b = Fr::from(self.bias);
                        let x = Fr::from(self.x);

                        // Row 0: y = x * w + b
                        config.s_mac.enable(&mut region, 0)?;
                        let x_c = region.assign_advice(config.a, 0, Value::known(x));
                        let b_adv = region.assign_advice(config.b, 0, Value::known(b));
                        let w_fixed = region.assign_fixed(config.fixed, 0, w);
                        let b_fixed = region.assign_fixed(config.fixed, 2, b);
                        region.constrain_equal(b_adv.cell(), b_fixed);
                        let y_val = x * w + b;
                        let y_c = region.assign_advice(config.c, 0, Value::known(y_val));

                        // Row 1: y2 = y * 1 + b
                        config.s_mac.enable(&mut region, 1)?;
                        y_c.copy_advice(&mut region, config.a, 1);
                        b_adv.copy_advice(&mut region, config.b, 1);
                        region.assign_fixed(config.fixed, 1, Fr::one());
                        let y2_c = region.assign_advice(config.c, 1, Value::known(y_val + b));

                        Ok([
                            w_fixed,
                            b_fixed,
                            x_c.cell(),
                            x_c.cell(),
                            y_c.cell(),
                            y2_c.cell(),
                        ])
                    },
                )?;
                for (row, cell) in cells.into_iter().enumerate() {
                    layouter.constrain_instance(cell, config.instance, row);
                }
                Ok(())
            }
        }

        let (weight, bias, x) = (9u64, 4u64, 12u64);
        let y = (weight as u128) * (x as u128) + (bias as u128);
        let model_commit = pair_digest(weight as u128, bias as u128);
        let in_d = pair_digest(x as u128, x as u128);
        let out_d = pair_digest(y, y + (bias as u128));

        // Setup externo de teste (cerimônia simulada apenas em #[cfg(test)])
        let params_kzg = ParamsKZG::<Bn256>::setup(K, StdRng::from_seed([0x51; 32]));
        let mut srs_bytes = Vec::new();
        params_kzg
            .write_custom(&mut srs_bytes, SerdeFormat::RawBytes)
            .unwrap();
        let srs_digest = Halo2ModelArtifact::compute_srs_digest(&srs_bytes);
        let srs = Halo2CeremonySrs::from_bytes(&srs_bytes, srs_digest).unwrap();

        let empty = MobileLinearCircuit { weight, bias, x: 0 };
        let vk = keygen_vk(&params_kzg, &empty).unwrap();
        let vk_bytes = vk.to_bytes(SerdeFormat::RawBytes);
        let vk_digest = Halo2ModelArtifact::compute_vk_digest(&vk_bytes);
        let pk = keygen_pk(&params_kzg, vk, &empty).unwrap();

        let artifact = Halo2ModelArtifact {
            model_commitment: model_commit,
            vk_digest,
            vk_bytes,
            circuit_k: K,
            srs_digest,
        };
        let verified_artifact =
            Halo2VerifiedArtifact::from_artifact::<MobileLinearCircuit>(&artifact, (weight, bias))
                .unwrap();
        let registry = Halo2ModelRegistry::new(vec![verified_artifact]).unwrap();
        let halo2_backend = Halo2ZkmlBackend::new(srs, registry).unwrap();

        let instances = halo2_public_instances(&model_commit, &in_d, &out_d);
        let instance_slices: &[&[Fr]] = &[&instances];
        let mut transcript = Blake2bWrite::<_, G1Affine, Challenge255<_>>::init(Vec::new());
        create_proof::<
            KZGCommitmentScheme<Bn256>,
            ProverSHPLONK<'_, Bn256>,
            Challenge255<G1Affine>,
            _,
            Blake2bWrite<Vec<u8>, G1Affine, Challenge255<G1Affine>>,
            _,
        >(
            &params_kzg,
            &pk,
            &[MobileLinearCircuit { weight, bias, x }],
            &[instance_slices],
            StdRng::from_seed([0x52; 32]),
            &mut transcript,
        )
        .unwrap();
        let zkml_proof =
            encode_halo2_kzg_v3_proof(model_commit, vk_digest, &transcript.finalize()).unwrap();

        // Monta bundle offline com input_digest e output_digest correspondentes à prova Halo2
        let keystore = StrongBoxKeyStore::init_keystore();
        let nonce = 77777u64;
        let app_meas = arkhe_core::hash_blake3(b"mobile_halo2_app");
        let challenge = TitanM2AttestationBinding::compute_attestation_challenge(nonce, &app_meas);
        let (attestation_blob, titan_root_cert) =
            build_keymint_attestation_chain(b"mobile-device", &challenge, b"boot-key", true, 0);
        let dev_hash = TitanM2AttestationBinding::compute_device_attestation_hash(
            &attestation_blob,
            nonce,
            &app_meas,
        );
        let inference_root = arkhe_core::hash_blake3(b"mobile_halo2_root");
        let afir_key = MlDsa65KeyPair::generate();
        let afir_pub = afir_key.public.clone();
        let signer = AfirSigner::new(afir_key);
        let receipt = signer
            .issue_receipt(
                "sess-mobile-halo2",
                1,
                1770000000,
                [0x6E; 16],
                "bafk2-blake3-linear",
                in_d,
                out_d,
                inference_root,
            )
            .unwrap();
        let wer = MobileWER {
            version: MOBILE_WER_VERSION,
            device_attestation_hash: dev_hash,
            app_id: arkhe_core::hash_blake3(b"arkhe.mobile"),
            action: MobileAction::InferenceExecution {
                model_name: "linear-v1".into(),
                token_count: 1,
            },
            input_digest: in_d,
            output_digest: out_d,
            policy_digest: arkhe_core::hash_blake3(b"policy"),
            performed_at: 1770000000,
            evidence_refs: vec![inference_root],
        };
        let mut mmr = LocalMmr::new();
        let idx = mmr.append_leaf(wer.compute_hash().unwrap());
        let mmr_proof = mmr.generate_inclusion_proof(idx).unwrap();
        let checkpoint = SealedCheckpoint::create_and_seal(
            1,
            &mmr,
            1770000000,
            keystore.strongbox_pqc(),
            keystore.tee_ed25519(),
        );
        let bundle = OfflineVerificationBundle {
            wer,
            mmr_proof,
            sealed_checkpoint: checkpoint,
            afir_receipt: Some(receipt),
            titan_m2_attestation_blob: attestation_blob,
            first_wer_nonce: nonce,
            app_measurement: app_meas,
            tee_quote: None,
            dcap_collateral: None,
            zkml_proof: Some(zkml_proof),
        };
        let trust_root = OfflineTrustRoot::strict(
            vec![keystore.strongbox_pqc().public.clone()],
            vec![keystore.tee_ed25519().verifying_key().to_bytes()],
            vec![afir_pub],
        )
        .with_titan_m2_roots(vec![titan_root_cert])
        .with_zkml_required(true);

        // 1. verify_bundle padrão DEVE falhar de forma fechada mesmo com prova Halo2 válida
        let default_report = OfflineBundleVerifier::verify_bundle(&bundle, &trust_root);
        assert!(!default_report.overall_valid);
        assert!(!default_report.zkml_proof_valid);

        // 2. verify_bundle_with_halo2 com backend configurado DEVE aceitar a prova real
        let halo2_report =
            OfflineBundleVerifier::verify_bundle_with_halo2(&bundle, &trust_root, &halo2_backend);
        assert!(halo2_report.overall_valid);
        assert!(halo2_report.zkml_proof_valid);

        // 3. verify_bundle_with_zkml com ZkmlVerifier::with_backend(halo2_backend) também aceita
        let zkml_verifier = ZkmlVerifier::with_backend(halo2_backend.clone());
        let direct_report =
            OfflineBundleVerifier::verify_bundle_with_zkml(&bundle, &trust_root, &zkml_verifier);
        assert!(direct_report.overall_valid);
        assert!(direct_report.zkml_proof_valid);

        // 4. Envelope legado v2 DEVE ser rejeitado
        let mut legacy_v2_bundle = bundle;
        legacy_v2_bundle.zkml_proof.as_mut().unwrap().proof_bytes[..18]
            .copy_from_slice(b"ARKHE-HALO2-KZG-v2");
        let v2_report = OfflineBundleVerifier::verify_bundle_with_halo2(
            &legacy_v2_bundle,
            &trust_root,
            &halo2_backend,
        );
        assert!(!v2_report.overall_valid);
        assert!(!v2_report.zkml_proof_valid);
    }

    #[test]
    fn test_halo2_kzg_proof_fails_closed_in_offline_bundle_verifier() {
        let inference_root = arkhe_core::hash_blake3(b"regression_root");
        let (mut bundle, trust_root, _) = build_signed_bundle(vec![inference_root], true);
        bundle.zkml_proof = Some(ZkmlProof {
            proof_system: arkhe_spice::HALO2_PROOF_SYSTEM.into(),
            model_commitment: arkhe_core::hash_blake3(b"llama3-weights"),
            proof_bytes: b"ARKHE-HALO2-KZG-v2forged-proof".to_vec(),
        });

        let report = OfflineBundleVerifier::verify_bundle(&bundle, &trust_root);
        assert!(!report.zkml_proof_valid);
        assert!(!report.overall_valid);
    }

    #[cfg(all(feature = "zkml-risc0", not(target_arch = "wasm32")))]
    #[test]
    fn test_halo2_kzg_proof_fails_closed_with_risc0_verifier() {
        let inference_root = arkhe_core::hash_blake3(b"regression_root");
        let (mut bundle, trust_root, _) = build_signed_bundle(vec![inference_root], true);
        bundle.zkml_proof = Some(ZkmlProof {
            proof_system: arkhe_spice::HALO2_PROOF_SYSTEM.into(),
            model_commitment: arkhe_core::hash_blake3(b"llama3-weights"),
            proof_bytes: b"ARKHE-HALO2-KZG-v2forged-proof".to_vec(),
        });

        let risc0_verifier =
            ZkmlVerifier::risc0_stark(vec![arkhe_core::hash_blake3(b"risc0-guest-image")]);
        let report =
            OfflineBundleVerifier::verify_bundle_with_zkml(&bundle, &trust_root, &risc0_verifier);
        assert!(!report.zkml_proof_valid);
        assert!(!report.overall_valid);
    }

    #[test]
    fn offline_bundle_nested_wer_and_report_reject_unknown_fields() {
        use arkhe_mobile_wer::{AttestationData, VerifiedTitanM2Attestation};

        let inference_root = arkhe_core::hash_blake3(b"f01-bundle-root");
        let (bundle, trust_root, _) = build_signed_bundle(vec![inference_root], true);

        // 1. OfflineVerificationBundle rejeita campo desconhecido dentro de wer (MobileWER)
        let mut bundle_wer_val =
            serde_json::to_value(&bundle).expect("serializar OfflineVerificationBundle");
        bundle_wer_val["wer"]
            .as_object_mut()
            .expect("objeto wer")
            .insert("rogue_wer_field".into(), serde_json::json!(true));
        let wer_err = serde_json::from_value::<OfflineVerificationBundle>(bundle_wer_val)
            .expect_err("MobileWER aninhado deve rejeitar campo desconhecido");
        assert!(wer_err.to_string().contains("unknown field"));

        // 2. OfflineVerificationBundle rejeita campo desconhecido dentro de wer.action (MobileAction)
        let mut bundle_action_val =
            serde_json::to_value(&bundle).expect("serializar OfflineVerificationBundle");
        bundle_action_val["wer"]["action"]["InferenceExecution"]
            .as_object_mut()
            .expect("objeto InferenceExecution")
            .insert("rogue_action_field".into(), serde_json::json!("x"));
        let action_err = serde_json::from_value::<OfflineVerificationBundle>(bundle_action_val)
            .expect_err("MobileAction aninhado deve rejeitar campo desconhecido");
        assert!(action_err.to_string().contains("unknown field"));

        // 3. OfflineTrustRoot rejeita campo desconhecido dentro de titan_m2_policy (TitanM2Policy)
        let mut trust_val = serde_json::to_value(&trust_root).expect("serializar OfflineTrustRoot");
        trust_val["titan_m2_policy"]
            .as_object_mut()
            .expect("objeto titan_m2_policy")
            .insert("rogue_policy_field".into(), serde_json::json!(1));
        let policy_err = serde_json::from_value::<OfflineTrustRoot>(trust_val)
            .expect_err("TitanM2Policy aninhada deve rejeitar campo desconhecido");
        assert!(policy_err.to_string().contains("unknown field"));

        // 4. AttestationData rejeita campo desconhecido
        let att_data = AttestationData {
            attestation_blob: vec![1, 2, 3],
            verified_boot_state: "VERIFIED_GREEN".into(),
            verified_boot_key: arkhe_core::hash_blake3(b"boot-key"),
            os_patch_level: 202604,
        };
        let mut att_data_val = serde_json::to_value(&att_data).expect("serializar AttestationData");
        att_data_val
            .as_object_mut()
            .expect("objeto AttestationData")
            .insert("rogue_attestation_data".into(), serde_json::json!(true));
        let att_data_err = serde_json::from_value::<AttestationData>(att_data_val)
            .expect_err("AttestationData deve rejeitar campo desconhecido");
        assert!(att_data_err.to_string().contains("unknown field"));

        // 5. VerifiedTitanM2Attestation rejeita campo desconhecido
        let verified_att = VerifiedTitanM2Attestation {
            attestation_challenge: vec![0xAA; 32],
            verified_boot_state: "VERIFIED_GREEN".into(),
            device_locked: true,
            verified_boot_key: vec![0xBB; 32],
            chain_len: 2,
        };
        let mut verified_att_val =
            serde_json::to_value(&verified_att).expect("serializar VerifiedTitanM2Attestation");
        verified_att_val
            .as_object_mut()
            .expect("objeto VerifiedTitanM2Attestation")
            .insert("rogue_verified_att".into(), serde_json::json!(99));
        let verified_att_err =
            serde_json::from_value::<VerifiedTitanM2Attestation>(verified_att_val)
                .expect_err("VerifiedTitanM2Attestation deve rejeitar campo desconhecido");
        assert!(verified_att_err.to_string().contains("unknown field"));

        // 6. VerificationReport rejeita campo desconhecido
        let report = OfflineBundleVerifier::verify_bundle(&bundle, &trust_root);
        let mut report_val = serde_json::to_value(&report).expect("serializar VerificationReport");
        report_val
            .as_object_mut()
            .expect("objeto VerificationReport")
            .insert("rogue_report_field".into(), serde_json::json!(false));
        let report_err = serde_json::from_value::<VerificationReport>(report_val)
            .expect_err("VerificationReport deve rejeitar campo desconhecido");
        assert!(report_err.to_string().contains("unknown field"));
    }
}
