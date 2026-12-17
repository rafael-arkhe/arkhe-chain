//! Verificação offline de recibos AFiR v2 assinados com ML-DSA-65 (NIST FIPS 204)
//! sob o contexto canônico [`Fips204Context::AfirV2`] (`b"arkhe-afir-v2"`).
//!
//! Este módulo opera em modo estritamente *fail-closed*: rejeita contextos vazios (`b""`),
//! contextos não registrados em [`Fips204Context`], contextos divergentes, comprimentos
//! inválidos de chave pública ou assinatura, versões de protocolo não suportadas e
//! payloads adulterados.

use arkhe_verify_primitives::{
    verify_ml_dsa_65_with_context_bytes, Fips204Context, SignatureError, FIPS204_CTX_AFIR_V2,
    ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SIGNATURE_LEN,
};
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

/// Erros tipados *fail-closed* retornados pela verificação offline AFiR v2.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AfirError {
    #[error("versão de recibo AFiR não suportada: esperado {expected}, recebido {actual}")]
    UnsupportedVersion { expected: u8, actual: u8 },

    #[error("o nonce do recibo AFiR não pode ser composto apenas por zeros")]
    ZeroNonce,

    #[error("o campo `{field}` do recibo AFiR excede o comprimento máximo u32")]
    FieldTooLong { field: &'static str },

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

impl AfirV2Receipt {
    /// Constrói o payload canônico enquadrado (`AFIR:RECEIPT:v2:`) assinado pelo emissor.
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

/// Verifica uma assinatura ML-DSA-65 usando um contexto FIPS 204 explicitamente registrado
/// em [`Fips204Context`]. Rejeita contexto vazio (`b""`) e qualquer contexto não registrado.
pub fn verify_afir_signature_with_context(
    message: &[u8],
    signature: &[u8],
    public_key: &[u8],
    context: &[u8],
) -> Result<(), AfirError> {
    if !Fips204Context::is_registered(context) {
        return Err(AfirError::UnregisteredContext);
    }
    if public_key.len() != ML_DSA_65_PUBLIC_KEY_LEN {
        return Err(AfirError::InvalidPublicKeyLength {
            expected: ML_DSA_65_PUBLIC_KEY_LEN,
            actual: public_key.len(),
        });
    }
    if signature.len() != ML_DSA_65_SIGNATURE_LEN {
        return Err(AfirError::InvalidSignatureLength {
            expected: ML_DSA_65_SIGNATURE_LEN,
            actual: signature.len(),
        });
    }
    verify_ml_dsa_65_with_context_bytes(message, signature, public_key, context).map_err(|err| {
        match err {
            SignatureError::UnregisteredContext => AfirError::UnregisteredContext,
            SignatureError::WrongPublicKeyLength { expected, actual } => {
                AfirError::InvalidPublicKeyLength { expected, actual }
            }
            SignatureError::WrongSignatureLength { expected, actual } => {
                AfirError::InvalidSignatureLength { expected, actual }
            }
            SignatureError::InvalidPublicKey
            | SignatureError::WeakPublicKey
            | SignatureError::InvalidSignature => AfirError::InvalidSignature,
        }
    })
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
    use arkhe_pqc_core::ml_dsa_65::keygen_ml_dsa_65_from_seed as ml_dsa_65_keygen_from_seed;
    use serde_json::Value;

    const AFIR_VECTORS_JSON: &str = include_str!("../../../../tests/vectors/afir_mldsa65_v1.json");

    #[test]
    fn afir_golden_vectors_parity_and_tamper_rejection() {
        let doc: Value =
            serde_json::from_str(AFIR_VECTORS_JSON).expect("afir_mldsa65_v1.json parses");
        assert_eq!(doc["domain"], "afir_mldsa65");
        assert_eq!(doc["algorithm"], "ML-DSA-65");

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
        let (pk, sk) = ml_dsa_65_keygen_from_seed(&[0x5Au8; 32]);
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
            .sign_with_seed(&[0u8; 32], &payload, AFIR_V2_FIPS204_CONTEXT)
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
            .sign_with_seed(&[0u8; 32], &payload, Fips204Context::AidV1.as_bytes())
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
}
