//! Envelope **`COSE_Sign1`** (RFC 9052 / RFC 9942) com payload **CBOR nativo** (`ciborium`)
//! e assinatura **`ML-DSA-65`** (`FIPS 204`, COSE `alg = -49`).

use crate::Afir;
use coset::{CborSerializable, CoseSign1, CoseSign1Builder, HeaderBuilder};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, Signer, SigningKey, Verifier,
    VerifyingKey,
};

/// ID IANA COSE provisório para `ML-DSA-65` (RFC 9052 / draft-ietf-cose-dilithium).
pub const COSE_ALG_ML_DSA_65: i64 = -49;
pub const AFIR_CBOR_CONTENT_TYPE: &str = "application/afir+cbor";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoseError {
    CborSerializationFailed,
    CborDeserializationFailed,
    CoseSerializationFailed,
    CoseParsingFailed,
    MissingPayload,
    InvalidAlgorithmHeader,
    InvalidPublicKey,
    InvalidSignature,
    SignatureVerificationFailed,
}

/// Serializa `Afir` em CBOR nativo **sem duplicar** `public_key_hex`/`signature_hex`
/// no payload (a assinatura `ML-DSA-65` vive exclusivamente no envelope `COSE_Sign1`).
pub fn wrap_afir_in_cose(afir: &Afir, sk: &SigningKey<MlDsa65>) -> Result<Vec<u8>, CoseError> {
    let mut compact = afir.clone();
    compact.signature.public_key_hex.clear();
    compact.signature.signature_hex.clear();

    let mut payload = Vec::new();
    ciborium::into_writer(&compact, &mut payload)
        .map_err(|_| CoseError::CborSerializationFailed)?;

    let kid_bytes = afir
        .model_digest
        .as_deref()
        .unwrap_or(afir.id.as_str())
        .as_bytes()
        .to_vec();

    let mut protected = HeaderBuilder::new()
        .content_type(AFIR_CBOR_CONTENT_TYPE.to_string())
        .key_id(kid_bytes)
        .build();
    protected.alg = Some(coset::RegisteredLabelWithPrivate::PrivateUse(
        COSE_ALG_ML_DSA_65,
    ));

    let sign1 = CoseSign1Builder::new()
        .protected(protected)
        .payload(payload)
        .create_signature(b"", |tbs| sk.sign(tbs).encode().to_vec())
        .build();

    sign1
        .to_vec()
        .map_err(|_| CoseError::CoseSerializationFailed)
}

/// Verifica assinatura `ML-DSA-65` do envelope `COSE_Sign1` e desserializa o `Afir` CBOR.
pub fn unwrap_cose_afir(
    cose_bytes: &[u8],
    vk: &VerifyingKey<MlDsa65>,
) -> Result<Afir, CoseError> {
    let sign1 = CoseSign1::from_slice(cose_bytes).map_err(|_| CoseError::CoseParsingFailed)?;

    // Verifica header protegido `alg == -49` (ML-DSA-65)
    let alg = sign1.protected.header.alg.as_ref().and_then(|a| match a {
        coset::RegisteredLabelWithPrivate::Assigned(alg) => {
            use coset::iana::EnumI64;
            Some(alg.to_i64())
        }
        coset::RegisteredLabelWithPrivate::PrivateUse(v) => Some(*v),
        _ => None,
    });

    if alg != Some(COSE_ALG_ML_DSA_65) {
        return Err(CoseError::InvalidAlgorithmHeader);
    }

    sign1
        .verify_signature(b"", |sig_bytes, tbs| {
            let enc_sig = EncodedSignature::<MlDsa65>::try_from(sig_bytes)
                .map_err(|_| CoseError::InvalidSignature)?;
            let sig =
                Signature::<MlDsa65>::decode(&enc_sig).ok_or(CoseError::InvalidSignature)?;
            vk.verify(tbs, &sig)
                .map_err(|_| CoseError::SignatureVerificationFailed)
        })
        .map_err(|_| CoseError::SignatureVerificationFailed)?;

    let payload = sign1.payload.as_deref().ok_or(CoseError::MissingPayload)?;
    let mut afir: Afir =
        ciborium::from_reader(payload).map_err(|_| CoseError::CborDeserializationFailed)?;
    // Reidrata chave pública e assinatura a partir do envelope COSE_Sign1 verificado
    afir.signature.public_key_hex = hex::encode(vk.encode());
    afir.signature.signature_hex = hex::encode(&sign1.signature);
    Ok(afir)
}

/// Helper para verificar `COSE_Sign1` a partir de chave pública codificada em bytes (`1.952 B`).
pub fn unwrap_cose_afir_with_pk_bytes(
    cose_bytes: &[u8],
    pk_bytes: &[u8],
) -> Result<Afir, CoseError> {
    let enc_vk =
        EncodedVerifyingKey::<MlDsa65>::try_from(pk_bytes).map_err(|_| CoseError::InvalidPublicKey)?;
    let vk = VerifyingKey::<MlDsa65>::decode(&enc_vk);
    unwrap_cose_afir(cose_bytes, &vk)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::sample_inference_afir;
    use ml_dsa::{Generate, Keypair};

    #[test]
    fn test_cose_round_trip() {
        let sk = SigningKey::<MlDsa65>::generate();
        let vk = sk.verifying_key();
        let afir = sample_inference_afir();

        let cose_bytes = wrap_afir_in_cose(&afir, &sk).expect("wrap must succeed");
        assert!(
            cose_bytes.len() < 6000,
            "expected compact COSE envelope < 6 KB, got {} B",
            cose_bytes.len()
        );
        let recovered = unwrap_cose_afir(&cose_bytes, &vk).expect("unwrap must succeed");
        assert_eq!(afir.id, recovered.id);
        assert_eq!(afir.input_commitment, recovered.input_commitment);
        assert_eq!(afir.autonomy_state, recovered.autonomy_state);
        assert_eq!(recovered.signature.public_key_hex.len(), 3904);
        assert_eq!(recovered.signature.signature_hex.len(), 6618);

        // Verifica também via bytes crus da chave pública (1.952 B)
        let recovered2 = unwrap_cose_afir_with_pk_bytes(&cose_bytes, &vk.encode())
            .expect("unwrap with pk bytes must succeed");
        assert_eq!(recovered, recovered2);
    }

    #[test]
    fn test_cose_wrong_key_rejected() {
        let sk1 = SigningKey::<MlDsa65>::generate();
        let sk2 = SigningKey::<MlDsa65>::generate();
        let afir = sample_inference_afir();

        let cose_bytes = wrap_afir_in_cose(&afir, &sk1).unwrap();
        let err = unwrap_cose_afir(&cose_bytes, &sk2.verifying_key()).unwrap_err();
        assert_eq!(err, CoseError::SignatureVerificationFailed);
    }

    #[test]
    fn test_cose_tampered_payload_rejected() {
        let sk = SigningKey::<MlDsa65>::generate();
        let vk = sk.verifying_key();
        let afir = sample_inference_afir();

        let mut cose_bytes = wrap_afir_in_cose(&afir, &sk).unwrap();
        let idx = cose_bytes.len() / 2;
        cose_bytes[idx] ^= 0x01;

        assert!(unwrap_cose_afir(&cose_bytes, &vk).is_err());
    }

    #[test]
    fn test_cose_headers_present() {
        let sk = SigningKey::<MlDsa65>::generate();
        let afir = sample_inference_afir();

        let cose_bytes = wrap_afir_in_cose(&afir, &sk).unwrap();
        let sign1 = CoseSign1::from_slice(&cose_bytes).unwrap();

        assert_eq!(
            sign1.protected.header.content_type,
            Some(coset::ContentType::Text(AFIR_CBOR_CONTENT_TYPE.to_string()))
        );
        assert!(!sign1.protected.header.key_id.is_empty());
    }
}
