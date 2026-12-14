use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer as MlDsaSigner, Verifier as MlDsaVerifier};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

/// Byte length of an Ed25519 public key.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
/// Byte length of an Ed25519 signature.
pub const ED25519_SIGNATURE_LEN: usize = 64;
/// Empty domain-separation context for FIPS 204 ML-DSA-65 signing/verification.
const ML_DSA_CONTEXT: &[u8] = &[];

#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    #[error("chave pública não confiável ou ausente nas raízes de confiança fixadas")]
    UntrustedKey,
    #[error("comprimento inválido de chave ou assinatura Ed25519")]
    InvalidEd25519KeyLength,
    #[error("assinatura Ed25519 inválida: {0}")]
    Ed25519(String),
    #[error("assinatura pós-quântica ML-DSA-65 inválida")]
    InvalidPqcSignature,
}

/// Verifies an Ed25519 signature strictly (`verify_strict`) against `public_key`.
pub fn verify_ed25519_strict(
    public_key: &[u8; ED25519_PUBLIC_KEY_LEN],
    message: &[u8],
    signature: &[u8; ED25519_SIGNATURE_LEN],
) -> Result<(), CryptoError> {
    let verifying_key =
        VerifyingKey::from_bytes(public_key).map_err(|e| CryptoError::Ed25519(e.to_string()))?;
    let sig = Signature::from_bytes(signature);
    verifying_key
        .verify_strict(message, &sig)
        .map_err(|e| CryptoError::Ed25519(e.to_string()))
}

/// ML-DSA-65 (FIPS 204) post-quantum digital signature (3309 bytes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MlDsa65Signature {
    pub sig_bytes: Vec<u8>,
}

/// ML-DSA-65 (FIPS 204) post-quantum public key (1952 bytes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MlDsa65PublicKey {
    pub key_bytes: Vec<u8>,
}

/// ML-DSA-65 (FIPS 204) keypair.
pub struct MlDsa65KeyPair {
    pub public: MlDsa65PublicKey,
    private: ml_dsa_65::PrivateKey,
}

impl MlDsa65KeyPair {
    pub fn generate() -> Self {
        let (pk, sk) = ml_dsa_65::try_keygen().expect("FIPS 204 ML-DSA-65 key generation failed");

        Self {
            public: MlDsa65PublicKey {
                key_bytes: pk.into_bytes().to_vec(),
            },
            private: sk,
        }
    }

    pub fn sign(&self, message: &[u8]) -> MlDsa65Signature {
        let sig = self
            .private
            .try_sign(message, ML_DSA_CONTEXT)
            .expect("FIPS 204 ML-DSA-65 signing failed");
        MlDsa65Signature {
            sig_bytes: sig.to_vec(),
        }
    }
}

impl MlDsa65PublicKey {
    pub fn verify(&self, message: &[u8], signature: &MlDsa65Signature) -> bool {
        let Ok(pk_bytes): Result<[u8; ml_dsa_65::PK_LEN], _> = self.key_bytes.as_slice().try_into()
        else {
            return false;
        };

        let Ok(sig_bytes): Result<[u8; ml_dsa_65::SIG_LEN], _> =
            signature.sig_bytes.as_slice().try_into()
        else {
            return false;
        };

        let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(pk_bytes) else {
            return false;
        };

        pk.verify(message, &sig_bytes, ML_DSA_CONTEXT)
    }
}

/// Distributed hybrid ML-DSA-65 (FIPS 204) + Ed25519 signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistributedHybridSignature {
    pub strongbox_pqc_sig: MlDsa65Signature,
    pub strongbox_pqc_pubkey: MlDsa65PublicKey,
    pub tee_ed25519_sig: Vec<u8>,
    pub tee_ed25519_pubkey: Vec<u8>,
}

impl DistributedHybridSignature {
    pub fn sign(pqc_key: &MlDsa65KeyPair, ed_key: &SigningKey, message: &[u8]) -> Self {
        let pqc_sig = pqc_key.sign(message);
        let ed_sig = ed_key.sign(message);

        Self {
            strongbox_pqc_sig: pqc_sig,
            strongbox_pqc_pubkey: pqc_key.public.clone(),
            tee_ed25519_sig: ed_sig.to_bytes().to_vec(),
            tee_ed25519_pubkey: ed_key.verifying_key().to_bytes().to_vec(),
        }
    }

    /// Verifies both signatures strictly against expected pinned public keys.
    pub fn verify(
        &self,
        message: &[u8],
        expected_pqc_pubkey: &MlDsa65PublicKey,
        expected_ed25519_pubkey: &[u8; 32],
    ) -> Result<(), CryptoError> {
        if self.strongbox_pqc_pubkey.key_bytes.len() != expected_pqc_pubkey.key_bytes.len()
            || !bool::from(
                self.strongbox_pqc_pubkey
                    .key_bytes
                    .as_slice()
                    .ct_eq(expected_pqc_pubkey.key_bytes.as_slice()),
            )
        {
            return Err(CryptoError::UntrustedKey);
        }

        if self.tee_ed25519_pubkey.len() != 32 || self.tee_ed25519_sig.len() != 64 {
            return Err(CryptoError::InvalidEd25519KeyLength);
        }

        if !bool::from(
            self.tee_ed25519_pubkey
                .as_slice()
                .ct_eq(expected_ed25519_pubkey.as_slice()),
        ) {
            return Err(CryptoError::UntrustedKey);
        }

        if !expected_pqc_pubkey.verify(message, &self.strongbox_pqc_sig) {
            return Err(CryptoError::InvalidPqcSignature);
        }

        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(&self.tee_ed25519_sig);
        verify_ed25519_strict(expected_ed25519_pubkey, message, &sig_bytes)
    }

    /// Verifies both signatures strictly against externally pinned trust roots.
    pub fn verify_against(
        &self,
        message: &[u8],
        trusted_pqc_keys: &[MlDsa65PublicKey],
        trusted_ed25519_keys: &[[u8; 32]],
    ) -> Result<(), CryptoError> {
        if trusted_pqc_keys.is_empty() || trusted_ed25519_keys.is_empty() {
            return Err(CryptoError::UntrustedKey);
        }

        if self.tee_ed25519_pubkey.len() != 32 || self.tee_ed25519_sig.len() != 64 {
            return Err(CryptoError::InvalidEd25519KeyLength);
        }

        let matched_pqc = trusted_pqc_keys.iter().find(|k| {
            k.key_bytes.len() == self.strongbox_pqc_pubkey.key_bytes.len()
                && bool::from(
                    k.key_bytes
                        .as_slice()
                        .ct_eq(self.strongbox_pqc_pubkey.key_bytes.as_slice()),
                )
        });
        let Some(pqc_key) = matched_pqc else {
            return Err(CryptoError::UntrustedKey);
        };

        let matched_ed = trusted_ed25519_keys
            .iter()
            .find(|k| bool::from(k.as_slice().ct_eq(self.tee_ed25519_pubkey.as_slice())));
        let Some(ed_key) = matched_ed else {
            return Err(CryptoError::UntrustedKey);
        };

        self.verify(message, pqc_key, ed_key)
    }
}
