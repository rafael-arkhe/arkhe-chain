//! Verificação criptográfica real **ML-DSA-65** (NIST FIPS 204) via crate Rust puro `ml-dsa`.

use crate::AfirViolation;
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, Verifier, VerifyingKey,
};

pub const ML_DSA_65_PUBKEY_BYTES: usize = 1952;
pub const ML_DSA_65_SIG_BYTES: usize = 3309;

/// Verifica criptograficamente uma assinatura **ML-DSA-65** sobre `message`.
pub fn verify_ml_dsa_65(
    message: &[u8],
    signature_hex: &str,
    public_key_hex: &str,
) -> Result<(), AfirViolation> {
    let pk_bytes = hex::decode(public_key_hex)
        .map_err(|_| AfirViolation::InvalidHexEncoding("signature.public_key_hex"))?;
    let sig_bytes = hex::decode(signature_hex)
        .map_err(|_| AfirViolation::InvalidHexEncoding("signature.signature_hex"))?;

    if pk_bytes.len() != ML_DSA_65_PUBKEY_BYTES {
        return Err(AfirViolation::InvalidPublicKeyLength);
    }
    if sig_bytes.len() != ML_DSA_65_SIG_BYTES {
        return Err(AfirViolation::InvalidSignatureLength);
    }

    let enc_vk = EncodedVerifyingKey::<MlDsa65>::try_from(pk_bytes.as_slice())
        .map_err(|_| AfirViolation::InvalidPublicKeyLength)?;
    let vk = VerifyingKey::<MlDsa65>::decode(&enc_vk);

    let enc_sig = EncodedSignature::<MlDsa65>::try_from(sig_bytes.as_slice())
        .map_err(|_| AfirViolation::InvalidSignatureLength)?;
    let sig = Signature::<MlDsa65>::decode(&enc_sig)
        .ok_or(AfirViolation::SignatureVerificationFailed)?;

    vk.verify(message, &sig)
        .map_err(|_| AfirViolation::SignatureVerificationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::{Generate, Keypair, Signer, SigningKey};

    #[test]
    fn test_ml_dsa_65_real_verification() {
        let sk = SigningKey::<MlDsa65>::generate();
        let vk = sk.verifying_key();
        let message = b"sadi-abin.afir/5.0.0-draft canonical payload";
        let sig = sk.sign(message);

        let pk_hex = hex::encode(vk.encode());
        let sig_hex = hex::encode(sig.encode());
        assert_eq!(pk_hex.len(), ML_DSA_65_PUBKEY_BYTES * 2);
        assert_eq!(sig_hex.len(), ML_DSA_65_SIG_BYTES * 2);

        verify_ml_dsa_65(message, &sig_hex, &pk_hex).expect("valid ML-DSA-65 signature must pass");
    }

    #[test]
    fn test_ml_dsa_65_byte_flip_rejected() {
        let sk = SigningKey::<MlDsa65>::generate();
        let vk = sk.verifying_key();
        let message = b"sadi-abin.afir/5.0.0-draft canonical payload";
        let sig = sk.sign(message);

        let mut sig_bytes = sig.encode().to_vec();
        sig_bytes[100] ^= 0x01;

        let err = verify_ml_dsa_65(message, &hex::encode(sig_bytes), &hex::encode(vk.encode()))
            .expect_err("flipped signature must fail");
        assert_eq!(err, AfirViolation::SignatureVerificationFailed);
    }

    #[test]
    fn test_ml_dsa_65_wrong_key_rejected() {
        let sk1 = SigningKey::<MlDsa65>::generate();
        let sk2 = SigningKey::<MlDsa65>::generate();
        let message = b"sadi-abin.afir/5.0.0-draft canonical payload";
        let sig = sk1.sign(message);

        let err = verify_ml_dsa_65(
            message,
            &hex::encode(sig.encode()),
            &hex::encode(sk2.verifying_key().encode()),
        )
        .expect_err("wrong verifying key must fail");
        assert_eq!(err, AfirViolation::SignatureVerificationFailed);
    }
}
