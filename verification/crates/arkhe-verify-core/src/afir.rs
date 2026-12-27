//! Verificação determinística offline de recibos AFiR v2 assinados com ML-DSA-65
//! (NIST FIPS 204) sob o contexto canônico [`Fips204Context::AfirV2`] (`b"arkhe-afir-v2"`).
//!
//! Toda verificação criptográfica é roteada pela fachada compartilhada [`crate::pqc`]
//! em modo estritamente *fail-closed*: rejeita contextos vazios (`b""`), contextos não
//! registrados em [`Fips204Context`], contextos divergentes, comprimentos inválidos de
//! chave pública ou assinatura, versões de protocolo não suportadas, raízes de confiança
//! vazias/não confiáveis e payloads adulterados.

use crate::pqc::{self, Fips204Context, PqcError, FIPS204_CTX_AFIR_V2};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Versão canônica do protocolo de recibo AFiR suportada por este verificador.
pub const AFIR_RECEIPT_VERSION: u8 = 2;

/// Contexto canônico NIST FIPS 204 para recibos AFiR v2 (`b"arkhe-afir-v2"`).
pub const AFIR_V2_CONTEXT: Fips204Context = Fips204Context::AfirV2;

/// Bytes brutos do contexto canônico NIST FIPS 204 para recibos AFiR v2.
pub const AFIR_V2_FIPS204_CONTEXT: &[u8] = FIPS204_CTX_AFIR_V2;

/// Prefixo de separação de domínio do payload canônico de recibos AFiR v2.
pub const AFIR_RECEIPT_V2_PREFIX: &[u8] = b"AFIR:RECEIPT:v2:";

/// Alias para o prefixo binário de domínio de recibos AFiR v2.
pub const AFIR_V2_SIGNING_DOMAIN: &[u8] = AFIR_RECEIPT_V2_PREFIX;

/// Erros tipados *fail-closed* retornados pela verificação offline AFiR v2.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AfirError {
    #[error("versão de recibo AFiR não suportada: esperado {expected}, recebido {actual}")]
    UnsupportedVersion { expected: u8, actual: u8 },

    #[error("o nonce do recibo AFiR não pode ser composto apenas por zeros")]
    ZeroNonce,

    #[error("o campo `{field}` do recibo AFiR excede o comprimento máximo u32")]
    FieldTooLong { field: &'static str },

    #[error("lista de chaves públicas confiáveis AFiR está vazia; falhando de forma fechada")]
    EmptyTrustRoot,

    #[error("chave pública do assinador AFiR não pertence ao conjunto confiável")]
    UntrustedSigner,

    #[error("contexto FIPS 204 não registrado ou vazio rejeitado em modo fail-closed")]
    UnregisteredContext,

    #[error("contexto FIPS 204 divergente: esperado `{expected}`")]
    ContextMismatch { expected: &'static str },

    #[error(
        "comprimento inválido de chave pública ML-DSA-65: esperado {expected}, recebido {actual}"
    )]
    InvalidPublicKeyLength { expected: usize, actual: usize },

    #[error(
        "comprimento inválido de assinatura ML-DSA-65: esperado {expected}, recebido {actual}"
    )]
    InvalidSignatureLength { expected: usize, actual: usize },

    #[error("falha na verificação criptográfica da assinatura ML-DSA-65")]
    InvalidSignature,
}

impl From<PqcError> for AfirError {
    fn from(err: PqcError) -> Self {
        match err {
            PqcError::UnregisteredContext => AfirError::UnregisteredContext,
            PqcError::WrongPublicKeyLength { expected, actual } => {
                AfirError::InvalidPublicKeyLength { expected, actual }
            }
            PqcError::WrongSignatureLength { expected, actual } => {
                AfirError::InvalidSignatureLength { expected, actual }
            }
            PqcError::PolicyRejected | PqcError::InvalidPublicKey | PqcError::InvalidSignature => {
                AfirError::InvalidSignature
            }
        }
    }
}

fn put_length_prefixed(
    out: &mut Vec<u8>,
    field_name: &'static str,
    field: &[u8],
) -> Result<(), AfirError> {
    let len =
        u32::try_from(field.len()).map_err(|_| AfirError::FieldTooLong { field: field_name })?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(field);
    Ok(())
}

/// Recibo AFiR v2 serializável para verificação offline independente de rede ou relógio.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AfirV2Receipt {
    pub version: u8,
    pub session_id: String,
    pub sequence_number: u64,
    pub timestamp: u64,
    pub nonce: [u8; 16],
    pub model_weights_cid: String,
    pub input_digest: [u8; 32],
    pub output_digest: [u8; 32],
    pub inference_root: [u8; 32],
    pub signer_public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Alias compatível para [`AfirV2Receipt`].
pub type AfirReceiptV2 = AfirV2Receipt;

impl AfirV2Receipt {
    /// Constrói o payload canônico enquadrado (`AFIR:RECEIPT:v2:`) assinado pelo emissor
    /// (compatível byte a byte com `arkhe_afir::AfirReceipt::compute_signing_payload`).
    pub fn compute_signing_payload(&self) -> Result<Vec<u8>, AfirError> {
        if self.version != AFIR_RECEIPT_VERSION {
            return Err(AfirError::UnsupportedVersion {
                expected: AFIR_RECEIPT_VERSION,
                actual: self.version,
            });
        }
        if self.nonce == [0u8; 16] {
            return Err(AfirError::ZeroNonce);
        }
        let mut data = Vec::new();
        data.extend_from_slice(AFIR_RECEIPT_V2_PREFIX);
        put_length_prefixed(&mut data, "session_id", self.session_id.as_bytes())?;
        data.extend_from_slice(&self.sequence_number.to_be_bytes());
        data.extend_from_slice(&self.timestamp.to_be_bytes());
        data.extend_from_slice(&self.nonce);
        put_length_prefixed(
            &mut data,
            "model_weights_cid",
            self.model_weights_cid.as_bytes(),
        )?;
        data.extend_from_slice(&self.input_digest);
        data.extend_from_slice(&self.output_digest);
        data.extend_from_slice(&self.inference_root);
        put_length_prefixed(&mut data, "signer_public_key", &self.signer_public_key)?;
        Ok(data)
    }

    /// Verifica o recibo offline sob [`Fips204Context::AfirV2`] (`b"arkhe-afir-v2"`).
    pub fn verify_offline(&self) -> Result<(), AfirError> {
        let payload = self.compute_signing_payload()?;
        verify_afir_v2_signature(&payload, &self.signature, &self.signer_public_key)
    }
}

/// Verifica uma assinatura ML-DSA-65 bruta sobre um payload AFiR v2 usando
/// a fachada [`crate::pqc`] com [`Fips204Context::AfirV2`].
pub fn verify_signature(
    pk_bytes: &[u8],
    payload: &[u8],
    sig_bytes: &[u8],
) -> Result<(), AfirError> {
    pqc::verify_mldsa65(pk_bytes, payload, sig_bytes, AFIR_V2_CONTEXT).map_err(AfirError::from)
}

/// Verifica um [`AfirV2Receipt`] contra um conjunto explícito e não vazio de
/// chaves públicas ML-DSA-65 confiáveis.
pub fn verify(receipt: &AfirV2Receipt, trusted_public_keys: &[&[u8]]) -> Result<(), AfirError> {
    if receipt.version != AFIR_RECEIPT_VERSION {
        return Err(AfirError::UnsupportedVersion {
            expected: AFIR_RECEIPT_VERSION,
            actual: receipt.version,
        });
    }
    if receipt.nonce == [0u8; 16] {
        return Err(AfirError::ZeroNonce);
    }
    if trusted_public_keys.is_empty() {
        return Err(AfirError::EmptyTrustRoot);
    }
    if !trusted_public_keys.contains(&receipt.signer_public_key.as_slice()) {
        return Err(AfirError::UntrustedSigner);
    }
    let payload = receipt.compute_signing_payload()?;
    verify_signature(&receipt.signer_public_key, &payload, &receipt.signature)
}

/// Verifica uma assinatura ML-DSA-65 usando um contexto FIPS 204 explicitamente registrado
/// em [`Fips204Context`] através da fachada [`crate::pqc`]. Rejeita contexto vazio (`b""`)
/// e qualquer contexto não registrado.
pub fn verify_afir_signature_with_context(
    message: &[u8],
    signature: &[u8],
    public_key: &[u8],
    context: &[u8],
) -> Result<(), AfirError> {
    pqc::verify_mldsa65_with_context_bytes(public_key, message, signature, context)
        .map_err(AfirError::from)
}

/// Verifica uma assinatura ML-DSA-65 de recibo AFiR v2 exigindo estritamente o contexto
/// canônico [`Fips204Context::AfirV2`] (`b"arkhe-afir-v2"`).
pub fn verify_afir_v2_signature(
    message: &[u8],
    signature: &[u8],
    public_key: &[u8],
) -> Result<(), AfirError> {
    verify_afir_v2_signature_with_context(
        message,
        signature,
        public_key,
        AFIR_V2_CONTEXT.as_bytes(),
    )
}

/// Verifica uma assinatura ML-DSA-65 exigindo que o contexto informado seja registrado **e**
/// exatamente igual a [`Fips204Context::AfirV2`] (`b"arkhe-afir-v2"`).
pub fn verify_afir_v2_signature_with_context(
    message: &[u8],
    signature: &[u8],
    public_key: &[u8],
    context: &[u8],
) -> Result<(), AfirError> {
    if !Fips204Context::is_registered(context) {
        return Err(AfirError::UnregisteredContext);
    }
    if context != AFIR_V2_CONTEXT.as_bytes() {
        return Err(AfirError::ContextMismatch {
            expected: AFIR_V2_CONTEXT.name(),
        });
    }
    verify_afir_signature_with_context(message, signature, public_key, context)
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_pqc_core::keygen_ml_dsa_65_from_seed;
    use serde_json::Value;

    const AFIR_VECTORS_JSON: &str = include_str!("../../../../tests/vectors/afir_mldsa65_v1.json");

    fn signed_receipt(seed: u8, context: &[u8]) -> (AfirReceiptV2, Vec<u8>) {
        let (pk, sk) = keygen_ml_dsa_65_from_seed(&[seed; 32]);
        let pk_bytes = pk.to_bytes().to_vec();
        let mut receipt = AfirReceiptV2 {
            version: AFIR_RECEIPT_VERSION,
            session_id: "sess-afir-01".to_string(),
            sequence_number: 1,
            timestamp: 1_700_000_000,
            nonce: [0xAB; 16],
            model_weights_cid: "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"
                .to_string(),
            input_digest: [0x11; 32],
            output_digest: [0x22; 32],
            inference_root: [0x33; 32],
            signer_public_key: pk_bytes.clone(),
            signature: Vec::new(),
        };
        let payload = receipt.compute_signing_payload().expect("payload");
        let sig = sk.sign_deterministic(&payload, context).expect("sign");
        receipt.signature = sig.to_vec();
        (receipt, pk_bytes)
    }

    #[test]
    fn verifies_valid_afir_v2_receipt_and_rejects_tampering_or_wrong_context() {
        let (receipt, pk) = signed_receipt(0x55, AFIR_V2_CONTEXT.as_bytes());
        assert_eq!(verify(&receipt, &[pk.as_slice()]), Ok(()));

        // Empty trust root fails closed.
        assert_eq!(verify(&receipt, &[]), Err(AfirError::EmptyTrustRoot));

        // Untrusted key fails closed.
        let other_pk = vec![0x99u8; pqc::ML_DSA_65_PUBLIC_KEY_LEN];
        assert_eq!(
            verify(&receipt, &[other_pk.as_slice()]),
            Err(AfirError::UntrustedSigner)
        );

        // Wrong version fails closed.
        let mut bad_ver = receipt.clone();
        bad_ver.version = 1;
        assert_eq!(
            verify(&bad_ver, &[pk.as_slice()]),
            Err(AfirError::UnsupportedVersion {
                expected: AFIR_RECEIPT_VERSION,
                actual: 1
            })
        );

        // Zero nonce fails closed.
        let mut zero_nonce = receipt.clone();
        zero_nonce.nonce = [0u8; 16];
        assert_eq!(
            verify(&zero_nonce, &[pk.as_slice()]),
            Err(AfirError::ZeroNonce)
        );

        // Tampered output digest fails signature verification.
        let mut tampered = receipt.clone();
        tampered.output_digest[0] ^= 0xFF;
        assert_eq!(
            verify(&tampered, &[pk.as_slice()]),
            Err(AfirError::InvalidSignature)
        );

        // Cross-context signature (AidV1 instead of AfirV2) fails verification.
        let (wrong_ctx, wrong_ctx_pk) = signed_receipt(0x56, Fips204Context::AidV1.as_bytes());
        assert_eq!(
            verify(&wrong_ctx, &[wrong_ctx_pk.as_slice()]),
            Err(AfirError::InvalidSignature)
        );
    }

    #[test]
    fn afir_golden_vectors_parity_and_tamper_rejection() {
        let doc: Value =
            serde_json::from_str(AFIR_VECTORS_JSON).expect("afir_mldsa65_v1.json parses");
        assert_eq!(doc["domain"], "afir_mldsa65");
        assert_eq!(doc["algorithm"], "ML-DSA-65");
        assert_eq!(
            doc["generator"].as_str(),
            Some("arkhe/crates/arkhe-crypto/src/bin/generate_fips204_vectors.rs"),
            "afir_mldsa65_v1.json deve referenciar o gerador canônico Rust (não scripts/generate_afir_vectors.py)"
        );

        let active_contexts = doc["active_contexts"]
            .as_array()
            .expect("active_contexts array");
        assert_eq!(
            active_contexts.len(),
            Fips204Context::ALL.len(),
            "afir_mldsa65_v1.json deve declarar exatamente os {} contextos FIPS-204 canônicos",
            Fips204Context::ALL.len()
        );
        for (idx, expected_ctx) in Fips204Context::ALL.iter().enumerate() {
            let entry = &active_contexts[idx];
            let expected_bytes = expected_ctx.as_bytes();
            let expected_ascii = std::str::from_utf8(expected_bytes).expect("ASCII FIPS-204");
            let expected_hex = hex::encode(expected_bytes);
            assert_eq!(
                entry["ascii"].as_str(),
                Some(expected_ascii),
                "active_contexts[{idx}].ascii divergente"
            );
            assert_eq!(
                entry["fips204_context_hex"].as_str(),
                Some(expected_hex.as_str()),
                "active_contexts[{idx}].fips204_context_hex divergente"
            );
            assert_eq!(
                entry["length_bytes"].as_u64(),
                Some(expected_bytes.len() as u64),
                "active_contexts[{idx}].length_bytes divergente"
            );
        }

        let vectors = doc["vectors"].as_array().expect("vectors array");
        assert!(
            !vectors.is_empty(),
            "afir_mldsa65_v1.json must contain vectors"
        );

        let mut verified_afir_v2_count = 0usize;

        for entry in vectors {
            let id = entry["id"].as_str().expect("vector id");
            let ctx = hex::decode(entry["fips204_context_hex"].as_str().expect("context hex"))
                .expect("valid context hex");
            let msg = hex::decode(entry["message_hex"].as_str().expect("message hex"))
                .expect("valid message hex");
            let pk = hex::decode(entry["public_key_hex"].as_str().expect("pk hex"))
                .expect("valid pk hex");
            let sig = hex::decode(entry["signature_hex"].as_str().expect("sig hex"))
                .expect("valid sig hex");
            let expected_valid = entry["expected_valid"].as_bool().expect("expected_valid");

            // Verifica integridade do digest BLAKE3 declarado no vetor.
            if let Some(expected_b3) = entry["payload_blake3_hex"].as_str() {
                let actual_b3 = hex::encode(blake3::hash(&msg).as_bytes());
                assert_eq!(actual_b3, expected_b3, "{id}: BLAKE3 digest mismatch");
            }

            assert!(
                Fips204Context::is_registered(&ctx),
                "{id}: context must be registered in Fips204Context"
            );

            let res = verify_afir_signature_with_context(&msg, &sig, &pk, &ctx);
            if expected_valid {
                assert_eq!(res, Ok(()), "{id}: expected valid vector to pass");

                // Para vetores afir-v2, verifica também o atalho estrito verify_afir_v2_signature.
                if ctx == AFIR_V2_FIPS204_CONTEXT {
                    verified_afir_v2_count += 1;
                    assert_eq!(
                        verify_afir_v2_signature(&msg, &sig, &pk),
                        Ok(()),
                        "{id}: verify_afir_v2_signature must accept valid afir-v2 vector"
                    );

                    // Payload adulterado deve falhar.
                    let mut tampered_msg = msg.clone();
                    tampered_msg[0] ^= 0x01;
                    assert_eq!(
                        verify_afir_v2_signature(&tampered_msg, &sig, &pk),
                        Err(AfirError::InvalidSignature),
                        "{id}: tampered payload must fail"
                    );

                    // Contexto vazio deve ser rejeitado fail-closed.
                    assert_eq!(
                        verify_afir_v2_signature_with_context(&msg, &sig, &pk, b""),
                        Err(AfirError::UnregisteredContext),
                        "{id}: empty context must fail closed"
                    );

                    // Contexto registrado errado deve ser rejeitado.
                    assert_eq!(
                        verify_afir_v2_signature_with_context(
                            &msg,
                            &sig,
                            &pk,
                            Fips204Context::AidV1.as_bytes()
                        ),
                        Err(AfirError::ContextMismatch {
                            expected: "arkhe-afir-v2"
                        }),
                        "{id}: wrong registered context must be rejected"
                    );
                }
            } else {
                assert!(
                    res.is_err(),
                    "{id}: expected invalid vector to fail verification"
                );
            }
        }

        assert!(
            verified_afir_v2_count >= 3,
            "expected at least 3 valid afir-v2 vectors (AFIR-MLDSA65-001, AFIR-001, AFIR-003)"
        );
    }

    #[test]
    fn afir_v2_receipt_offline_roundtrip_and_tamper_rejection() {
        let (pk, sk) = arkhe_pqc_core::keygen_ml_dsa_65_from_seed(&[0x5Au8; 32]);
        let pk_bytes = pk.to_bytes().to_vec();

        let mut receipt = AfirV2Receipt {
            version: AFIR_RECEIPT_VERSION,
            session_id: "sess-afir-offline-001".to_string(),
            sequence_number: 7,
            timestamp: 1_760_000_000,
            nonce: [0xA5u8; 16],
            model_weights_cid: "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"
                .to_string(),
            input_digest: [0x11u8; 32],
            output_digest: [0x22u8; 32],
            inference_root: [0x33u8; 32],
            signer_public_key: pk_bytes,
            signature: Vec::new(),
        };

        let payload = receipt.compute_signing_payload().expect("payload");
        let sig = sk
            .sign_deterministic(&payload, AFIR_V2_FIPS204_CONTEXT)
            .expect("sign afir-v2");
        receipt.signature = sig.to_vec();

        assert_eq!(receipt.verify_offline(), Ok(()));

        // Payload adulterado deve falhar.
        let mut tampered_payload = receipt.clone();
        tampered_payload.sequence_number = 8;
        assert_eq!(
            tampered_payload.verify_offline(),
            Err(AfirError::InvalidSignature)
        );

        // Assinatura gerada com contexto vazio deve falhar.
        let mut empty_ctx_receipt = receipt.clone();
        let empty_ctx_sig = sk
            .sign_deterministic_legacy_empty_context(&payload)
            .expect("sign empty ctx");
        empty_ctx_receipt.signature = empty_ctx_sig.to_vec();
        assert_eq!(
            empty_ctx_receipt.verify_offline(),
            Err(AfirError::InvalidSignature)
        );

        // Assinatura gerada sob outro contexto registrado deve falhar.
        let mut wrong_ctx_receipt = receipt.clone();
        let wrong_ctx_sig = sk
            .sign_deterministic(&payload, Fips204Context::AidV1.as_bytes())
            .expect("sign wrong ctx");
        wrong_ctx_receipt.signature = wrong_ctx_sig.to_vec();
        assert_eq!(
            wrong_ctx_receipt.verify_offline(),
            Err(AfirError::InvalidSignature)
        );

        // Versão não suportada e nonce zero devem falhar antes da assinatura.
        let mut bad_version = receipt.clone();
        bad_version.version = 1;
        assert_eq!(
            bad_version.verify_offline(),
            Err(AfirError::UnsupportedVersion {
                expected: 2,
                actual: 1
            })
        );

        let mut zero_nonce = receipt;
        zero_nonce.nonce = [0u8; 16];
        assert_eq!(zero_nonce.verify_offline(), Err(AfirError::ZeroNonce));
    }

    #[test]
    fn afir_v2_receipt_rejects_unknown_fields_fail_closed() {
        let receipt = AfirV2Receipt {
            version: AFIR_RECEIPT_VERSION,
            session_id: "sess-afir-f01".to_string(),
            sequence_number: 1,
            timestamp: 1_760_000_000,
            nonce: [0xA5u8; 16],
            model_weights_cid: "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"
                .to_string(),
            input_digest: [0x11u8; 32],
            output_digest: [0x22u8; 32],
            inference_root: [0x33u8; 32],
            signer_public_key: vec![0x01; 32],
            signature: vec![0x02; 64],
        };
        let mut json = serde_json::to_value(&receipt).expect("serializar AfirV2Receipt");
        json.as_object_mut().expect("objeto JSON").insert(
            "campo_desconhecido_f01".to_string(),
            serde_json::json!(true),
        );
        let err = serde_json::from_value::<AfirV2Receipt>(json)
            .expect_err("FAIL_CLOSED: AfirV2Receipt aceitou campo desconhecido");
        assert!(
            err.to_string().contains("unknown field"),
            "erro inesperado ao rejeitar campo desconhecido em AfirV2Receipt: {err}"
        );
    }
}
