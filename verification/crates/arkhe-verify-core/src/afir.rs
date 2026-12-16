//! Verificador determinístico offline de recibos AFiR v2 (ML-DSA-65 / FIPS 204).
//!
//! Roteia toda verificação criptográfica pela fachada compartilhada [`crate::pqc`]
//! sob o contexto canônico [`Fips204Context::AfirV2`] (`b"arkhe-afir-v2"`).

use crate::pqc::{self, Fips204Context, PqcError};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Versão canônica de protocolo para recibos AFiR v2.
pub const AFIR_RECEIPT_VERSION: u8 = 2;

/// Prefixo binário de domínio para o payload assinado de recibos AFiR v2.
pub const AFIR_V2_SIGNING_DOMAIN: &[u8] = b"AFIR:RECEIPT:v2:";

/// Contexto FIPS 204 obrigatório para recibos AFiR v2 (`b"arkhe-afir-v2"`).
pub const AFIR_V2_CONTEXT: Fips204Context = Fips204Context::AfirV2;

/// Recibo AFiR v2 offline verificável sem I/O ou relógio.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AfirReceiptV2 {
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

/// Erros fail-closed na verificação de recibos AFiR v2.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AfirError {
    #[error("versão de recibo AFiR não suportada: {version} (esperada {AFIR_RECEIPT_VERSION})")]
    UnsupportedVersion { version: u8 },
    #[error("nonce do recibo AFiR não pode ser composto apenas por zeros")]
    ZeroNonce,
    #[error("campo `{field}` do recibo AFiR excede o comprimento máximo u32")]
    FieldTooLong { field: &'static str },
    #[error("lista de chaves públicas confiáveis AFiR está vazia; falhando de forma fechada")]
    EmptyTrustRoot,
    #[error("chave pública do assinador AFiR não pertence ao conjunto confiável")]
    UntrustedSigner,
    #[error("falha na verificação criptográfica ML-DSA-65 do recibo AFiR: {0}")]
    Signature(#[from] PqcError),
}

fn put(out: &mut Vec<u8>, field_name: &'static str, field: &[u8]) -> Result<(), AfirError> {
    let len =
        u32::try_from(field.len()).map_err(|_| AfirError::FieldTooLong { field: field_name })?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(field);
    Ok(())
}

impl AfirReceiptV2 {
    /// Calcula o payload canônico assinado de um recibo AFiR v2
    /// (compatível byte a byte com `arkhe_afir::AfirReceipt::compute_signing_payload`).
    pub fn compute_signing_payload(&self) -> Result<Vec<u8>, AfirError> {
        let mut data = Vec::new();
        data.extend_from_slice(AFIR_V2_SIGNING_DOMAIN);
        put(&mut data, "session_id", self.session_id.as_bytes())?;
        data.extend_from_slice(&self.sequence_number.to_be_bytes());
        data.extend_from_slice(&self.timestamp.to_be_bytes());
        data.extend_from_slice(&self.nonce);
        put(
            &mut data,
            "model_weights_cid",
            self.model_weights_cid.as_bytes(),
        )?;
        data.extend_from_slice(&self.input_digest);
        data.extend_from_slice(&self.output_digest);
        data.extend_from_slice(&self.inference_root);
        put(&mut data, "signer_public_key", &self.signer_public_key)?;
        Ok(data)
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

/// Verifica um [`AfirReceiptV2`] contra um conjunto explícito e não vazio de
/// chaves públicas ML-DSA-65 confiáveis.
pub fn verify(receipt: &AfirReceiptV2, trusted_public_keys: &[&[u8]]) -> Result<(), AfirError> {
    if receipt.version != AFIR_RECEIPT_VERSION {
        return Err(AfirError::UnsupportedVersion {
            version: receipt.version,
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

#[cfg(test)]
mod tests {
    use super::*;
    use fips204::{
        ml_dsa_65,
        traits::{KeyGen, SerDes, Signer},
    };

    fn signed_receipt(seed: u8, context: &[u8]) -> (AfirReceiptV2, Vec<u8>) {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[seed; 32]);
        let pk_bytes = pk.into_bytes().to_vec();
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
        let sig = sk
            .try_sign_with_seed(&[seed.wrapping_add(1); 32], &payload, context)
            .expect("sign");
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
            Err(AfirError::UnsupportedVersion { version: 1 })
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
            Err(AfirError::Signature(PqcError::InvalidSignature))
        );

        // Cross-context signature (AidV1 instead of AfirV2) fails verification.
        let (wrong_ctx, wrong_ctx_pk) = signed_receipt(0x56, Fips204Context::AidV1.as_bytes());
        assert_eq!(
            verify(&wrong_ctx, &[wrong_ctx_pk.as_slice()]),
            Err(AfirError::Signature(PqcError::InvalidSignature))
        );
    }
}
