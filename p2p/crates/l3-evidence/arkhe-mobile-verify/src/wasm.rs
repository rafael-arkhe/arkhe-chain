use crate::bundle::{
    OfflineBundleVerifier, OfflineTrustRoot, OfflineVerificationBundle, VerificationReport,
};
use arkhe_afir::{AfirReceipt, AfirVerifier};
use arkhe_crypto::MlDsa65PublicKey;
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

/// Relatório JSON retornado pela verificação criptográfica offline de recibo AFiR em WASM.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AfirVerificationReport {
    pub valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// WASM export interface for lightweight web/embedded verification
#[wasm_bindgen]
pub fn verify_bundle_json(bundle_json: &str, trust_root_json: &str) -> Result<String, String> {
    let bundle: OfflineVerificationBundle =
        arkhe_core::from_strict_json_slice(bundle_json.as_bytes())
            .map_err(|e| format!("Failed to parse OfflineVerificationBundle JSON: {}", e))?;
    let trust_root: OfflineTrustRoot =
        arkhe_core::from_strict_json_slice(trust_root_json.as_bytes())
            .map_err(|e| format!("Failed to parse OfflineTrustRoot JSON: {}", e))?;
    let report: VerificationReport = OfflineBundleVerifier::verify_bundle(&bundle, &trust_root);
    serde_json::to_string(&report)
        .map_err(|e| format!("Failed to serialize VerificationReport JSON: {}", e))
}

/// Verifica um recibo AFiR via ML-DSA-65 contra chaves confiáveis externas em modo fail-closed.
#[wasm_bindgen]
pub fn verify_afir_receipt_json(
    receipt_json: &str,
    trusted_keys_json: &str,
) -> Result<String, String> {
    let receipt: AfirReceipt = arkhe_core::from_strict_json_slice(receipt_json.as_bytes())
        .map_err(|e| format!("Falha ao desserializar AfirReceipt JSON: {}", e))?;
    let trusted_keys: Vec<MlDsa65PublicKey> =
        arkhe_core::from_strict_json_slice(trusted_keys_json.as_bytes())
            .map_err(|e| format!("Falha ao desserializar chaves confiáveis AFiR JSON: {}", e))?;

    let report = if trusted_keys.is_empty() {
        AfirVerificationReport {
            valid: false,
            error: Some("Lista de chaves confiáveis AFiR vazia; verificação fail-closed".into()),
        }
    } else {
        match AfirVerifier::verify_offline(&receipt, &trusted_keys) {
            Ok(()) => AfirVerificationReport {
                valid: true,
                error: None,
            },
            Err(err) => AfirVerificationReport {
                valid: false,
                error: Some(err.to_string()),
            },
        }
    };

    serde_json::to_string(&report)
        .map_err(|e| format!("Falha ao serializar AfirVerificationReport JSON: {}", e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_afir::AfirSigner;
    use arkhe_core::Digest32;
    use arkhe_crypto::MlDsa65KeyPair;
    use arkhe_mobile_mmr::{LocalMmr, SealedCheckpoint, StrongBoxKeyStore};
    use arkhe_mobile_wer::{
        build_keymint_attestation_chain, MobileAction, MobileWER, TitanM2AttestationBinding,
        MOBILE_WER_VERSION,
    };
    use arkhe_spice::{EmbeddedDcapCollateral, TeeQuote, INTEL_TDX_VENDOR};

    fn make_wasm_bundle(
        evidence_refs: Vec<Digest32>,
        include_afir: bool,
    ) -> (OfflineVerificationBundle, OfflineTrustRoot, Digest32) {
        let keystore = StrongBoxKeyStore::init_keystore();
        let nonce = 98765u64;
        let app_meas = arkhe_core::hash_blake3(b"wasm_app_apk_hash");
        let challenge = TitanM2AttestationBinding::compute_attestation_challenge(nonce, &app_meas);
        let (attestation_blob, titan_root_cert) =
            build_keymint_attestation_chain(b"wasm-device", &challenge, b"boot-key", true, 0);
        let dev_hash = TitanM2AttestationBinding::compute_device_attestation_hash(
            &attestation_blob,
            nonce,
            &app_meas,
        );

        let input_d = arkhe_core::hash_blake3(b"wasm_prompt");
        let output_d = arkhe_core::hash_blake3(b"wasm_reply");
        let inference_root = arkhe_core::hash_blake3(b"wasm_root");

        let afir_key = MlDsa65KeyPair::generate();
        let afir_pub = afir_key.public.clone();
        let signer = AfirSigner::new(afir_key);
        let receipt = if include_afir {
            Some(
                signer
                    .issue_receipt(
                        "sess-wasm",
                        1,
                        1770000000,
                        [0x5D; 16],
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
            app_id: arkhe_core::hash_blake3(b"arkhe.mobile.wasm"),
            action: MobileAction::InferenceExecution {
                model_name: "llama3".into(),
                token_count: 16,
            },
            input_digest: input_d,
            output_digest: output_d,
            policy_digest: arkhe_core::hash_blake3(b"policy"),
            performed_at: 1770000000,
            evidence_refs,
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

    #[test]
    fn test_wasm_json_interface_error() {
        let res = verify_bundle_json("invalid json", "{}");
        assert!(res.is_err());
    }

    #[test]
    fn test_wasm_verify_bundle_json_enforces_fail_closed_policies() {
        let inference_root = arkhe_core::hash_blake3(b"wasm_root");
        let (valid_bundle, trust_root, _) = make_wasm_bundle(vec![inference_root], true);
        let trust_json = serde_json::to_string(&trust_root).unwrap();

        // 1. Valid bundle succeeds via JSON entrypoint
        let valid_json = serde_json::to_string(&valid_bundle).unwrap();
        let ok_report: VerificationReport =
            serde_json::from_str(&verify_bundle_json(&valid_json, &trust_json).unwrap()).unwrap();
        assert!(ok_report.overall_valid);
        assert!(ok_report.afir_provenance_valid);
        assert!(ok_report.inference_root_valid);

        // 2. Absent AFiR receipt under strict policy fails closed via JSON entrypoint
        let mut no_afir_bundle = valid_bundle.clone();
        no_afir_bundle.afir_receipt = None;
        let no_afir_json = serde_json::to_string(&no_afir_bundle).unwrap();
        let no_afir_report: VerificationReport =
            serde_json::from_str(&verify_bundle_json(&no_afir_json, &trust_json).unwrap()).unwrap();
        assert!(!no_afir_report.overall_valid);
        assert!(!no_afir_report.afir_provenance_valid);

        // 3. Empty evidence_refs fails closed via JSON entrypoint
        let (empty_refs_bundle, empty_refs_trust, _) = make_wasm_bundle(vec![], true);
        let empty_refs_json = serde_json::to_string(&empty_refs_bundle).unwrap();
        let empty_refs_trust_json = serde_json::to_string(&empty_refs_trust).unwrap();
        let empty_refs_report: VerificationReport = serde_json::from_str(
            &verify_bundle_json(&empty_refs_json, &empty_refs_trust_json).unwrap(),
        )
        .unwrap();
        assert!(!empty_refs_report.overall_valid);
        assert!(!empty_refs_report.afir_provenance_valid);
        assert!(!empty_refs_report.inference_root_valid);

        // 4. Present TDX quote with unset verification_time_unix_secs fails closed via JSON entrypoint
        let mut tee_bundle = valid_bundle;
        tee_bundle.tee_quote = Some(TeeQuote {
            vendor: INTEL_TDX_VENDOR.into(),
            enclave_measurement: Digest32::ZERO,
            report_data: inference_root,
            raw_quote: b"synthetic-quote".to_vec(),
        });
        tee_bundle.dcap_collateral = Some(EmbeddedDcapCollateral {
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
        });
        let tee_json = serde_json::to_string(&tee_bundle).unwrap();
        let tee_report: VerificationReport =
            serde_json::from_str(&verify_bundle_json(&tee_json, &trust_json).unwrap()).unwrap();
        assert!(!tee_report.overall_valid);
        assert!(!tee_report.tee_attestation_valid);
    }

    #[test]
    fn test_wasm_verify_afir_receipt_json_rejects_untrusted_keys_and_forged_signature() {
        let keypair = MlDsa65KeyPair::generate();
        let trusted_keys = vec![keypair.public.clone()];
        let signer = AfirSigner::new(keypair);

        let receipt = signer
            .issue_receipt(
                "sess-wasm-afir",
                1,
                1770000000,
                [0x7E; 16],
                "bafk2-blake3-llama",
                arkhe_core::hash_blake3(b"in"),
                arkhe_core::hash_blake3(b"out"),
                arkhe_core::hash_blake3(b"root"),
            )
            .unwrap();

        let receipt_json = serde_json::to_string(&receipt).unwrap();
        let trusted_keys_json = serde_json::to_string(&trusted_keys).unwrap();

        // 1. Recibo válido com chave confiável é aprovado
        let ok_report: AfirVerificationReport = serde_json::from_str(
            &verify_afir_receipt_json(&receipt_json, &trusted_keys_json).unwrap(),
        )
        .unwrap();
        assert!(ok_report.valid);
        assert!(ok_report.error.is_none());

        // 2. Lista vazia de chaves confiáveis falha de forma fechada
        let empty_report: AfirVerificationReport =
            serde_json::from_str(&verify_afir_receipt_json(&receipt_json, "[]").unwrap()).unwrap();
        assert!(!empty_report.valid);
        assert!(empty_report.error.is_some());

        // 3. Chave fora da lista confiável é rejeitada
        let foreign_keys_json =
            serde_json::to_string(&vec![MlDsa65KeyPair::generate().public]).unwrap();
        let untrusted_report: AfirVerificationReport = serde_json::from_str(
            &verify_afir_receipt_json(&receipt_json, &foreign_keys_json).unwrap(),
        )
        .unwrap();
        assert!(!untrusted_report.valid);

        // 4. Assinatura ML-DSA-65 adulterada é rejeitada
        let mut forged = receipt;
        forged.signature.sig_bytes[0] ^= 0xFF;
        let forged_json = serde_json::to_string(&forged).unwrap();
        let forged_report: AfirVerificationReport = serde_json::from_str(
            &verify_afir_receipt_json(&forged_json, &trusted_keys_json).unwrap(),
        )
        .unwrap();
        assert!(!forged_report.valid);
    }

    fn append_json_object_field(json: &str, field_fragment: &str) -> String {
        let trimmed = json.trim_end();
        assert!(
            trimmed.ends_with('}'),
            "esperado objeto JSON terminado em '}}'"
        );
        let mut out = trimmed[..trimmed.len() - 1].to_string();
        out.push(',');
        out.push_str(field_fragment);
        out.push('}');
        out
    }

    #[test]
    fn verify_bundle_json_rejects_duplicate_keys_and_unknown_trust_root_fields() {
        let inference_root = arkhe_core::hash_blake3(b"wasm_root");
        let (valid_bundle, trust_root, _) = make_wasm_bundle(vec![inference_root], true);
        let valid_bundle_json = serde_json::to_string(&valid_bundle).unwrap();
        let valid_trust_json = serde_json::to_string(&trust_root).unwrap();

        // 1. Campo desconhecido em OfflineTrustRoot deve ser rejeitado (schema fechado)
        let unknown_trust_json =
            append_json_object_field(&valid_trust_json, r#""unexpected_trust_field":true"#);
        let err = verify_bundle_json(&valid_bundle_json, &unknown_trust_json)
            .expect_err("OfflineTrustRoot deve rejeitar campos desconhecidos");
        assert!(
            err.contains("unknown field"),
            "erro esperado de campo desconhecido em OfflineTrustRoot: {err}"
        );

        // 2. Campo desconhecido em OfflineVerificationBundle deve ser rejeitado (schema fechado)
        let unknown_bundle_json =
            append_json_object_field(&valid_bundle_json, r#""unexpected_bundle_field":1"#);
        let err = verify_bundle_json(&unknown_bundle_json, &valid_trust_json)
            .expect_err("OfflineVerificationBundle deve rejeitar campos desconhecidos");
        assert!(
            err.contains("unknown field"),
            "erro esperado de campo desconhecido em OfflineVerificationBundle: {err}"
        );

        // 3. Chave JSON duplicada em OfflineVerificationBundle deve ser rejeitada pelo parser estrito
        let dup_bundle_json = append_json_object_field(
            &valid_bundle_json,
            &format!(r#""first_wer_nonce":{}"#, valid_bundle.first_wer_nonce),
        );
        let err = verify_bundle_json(&dup_bundle_json, &valid_trust_json)
            .expect_err("verify_bundle_json deve rejeitar chaves duplicadas no bundle");
        assert!(
            err.contains("chave JSON duplicada rejeitada em modo estrito: first_wer_nonce"),
            "erro esperado de chave duplicada em modo estrito no bundle: {err}"
        );

        // 4. Chave JSON duplicada em OfflineTrustRoot deve ser rejeitada pelo parser estrito
        let dup_trust_json =
            append_json_object_field(&valid_trust_json, r#""require_afir_provenance":true"#);
        let err = verify_bundle_json(&valid_bundle_json, &dup_trust_json)
            .expect_err("verify_bundle_json deve rejeitar chaves duplicadas na raiz de confiança");
        assert!(
            err.contains("chave JSON duplicada rejeitada em modo estrito: require_afir_provenance"),
            "erro esperado de chave duplicada em modo estrito na raiz de confiança: {err}"
        );
    }

    #[test]
    fn verify_afir_receipt_json_rejects_duplicate_keys() {
        let keypair = MlDsa65KeyPair::generate();
        let trusted_keys = vec![keypair.public.clone()];
        let signer = AfirSigner::new(keypair);

        let receipt = signer
            .issue_receipt(
                "sess-wasm-afir-dup",
                1,
                1770000000,
                [0x7F; 16],
                "bafk2-blake3-llama",
                arkhe_core::hash_blake3(b"in"),
                arkhe_core::hash_blake3(b"out"),
                arkhe_core::hash_blake3(b"root"),
            )
            .unwrap();

        let receipt_json = serde_json::to_string(&receipt).unwrap();
        let trusted_keys_json = serde_json::to_string(&trusted_keys).unwrap();

        // 1. Chave JSON duplicada em AfirReceipt deve ser rejeitada pelo parser estrito
        let dup_receipt_json =
            append_json_object_field(&receipt_json, r#""session_id":"sess-wasm-afir-dup""#);
        let err = verify_afir_receipt_json(&dup_receipt_json, &trusted_keys_json)
            .expect_err("verify_afir_receipt_json deve rejeitar chaves duplicadas no recibo");
        assert!(
            err.contains("chave JSON duplicada rejeitada em modo estrito: session_id"),
            "erro esperado de chave duplicada em modo estrito no recibo: {err}"
        );

        // 2. Chave JSON duplicada em trusted_keys_json deve ser rejeitada pelo parser estrito
        let single_key_json = serde_json::to_string(&trusted_keys[0]).unwrap();
        let key_bytes_json = serde_json::to_string(&trusted_keys[0].key_bytes).unwrap();
        let dup_key_obj = append_json_object_field(
            &single_key_json,
            &format!(r#""key_bytes":{key_bytes_json}"#),
        );
        let dup_trusted_keys_json = format!("[{dup_key_obj}]");
        let err = verify_afir_receipt_json(&receipt_json, &dup_trusted_keys_json).expect_err(
            "verify_afir_receipt_json deve rejeitar chaves duplicadas nas chaves confiáveis",
        );
        assert!(
            err.contains("chave JSON duplicada rejeitada em modo estrito: key_bytes"),
            "erro esperado de chave duplicada em modo estrito nas chaves confiáveis: {err}"
        );

        // 3. Campo desconhecido em AfirVerificationReport deve ser rejeitado (schema fechado)
        let unknown_report_json = r#"{"valid":true,"unexpected_report_field":1}"#;
        let err = serde_json::from_str::<AfirVerificationReport>(unknown_report_json)
            .expect_err("AfirVerificationReport deve rejeitar campos desconhecidos");
        assert!(
            err.to_string().contains("unknown field"),
            "erro esperado de campo desconhecido em AfirVerificationReport: {err}"
        );

        // 4. Colisão Unicode NFC de chaves em AfirReceipt deve ser rejeitada pelo parser estrito F0.1
        let nfc_dup_receipt_json =
            append_json_object_field(&receipt_json, r#""caf\u00e9":1,"cafe\u0301":2"#);
        let err = verify_afir_receipt_json(&nfc_dup_receipt_json, &trusted_keys_json)
            .expect_err("verify_afir_receipt_json deve rejeitar colisão Unicode NFC no recibo");
        assert!(
            err.contains("colisão Unicode NFC rejeitada em modo estrito: caf\u{00e9}"),
            "erro esperado de colisão NFC em modo estrito no recibo: {err}"
        );
    }
}
