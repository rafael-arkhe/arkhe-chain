//! Abstração `KeyStore` e adaptador `LocalKeyStore` para ***crypto-shredding*** (`I-ABIN-32`).
//!
//! Cada registro com PII é cifrado com **DEK AES-256-GCM única** por titular/finalidade.
//! Ao atingir `retention_max_afir`, `shred_dek` zera os bytes da chave em memória (`zeroize`),
//! remove a referência e emite um `ShredReceipt` com `shredded_at`.

use crate::Afir;
use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use chrono::{DateTime, Utc};
use std::collections::HashMap;
use std::sync::Mutex;
use uuid::Uuid;
use zeroize::Zeroize;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyStoreError {
    KeyNotFound,
    AlreadyShredded,
    RandomnessFailed,
    EncryptionFailed,
    DecryptionFailed,
    InvalidCiphertext,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DekHandle {
    pub dek_ref: String,
    pub titular_id: String,
    pub finalidade: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShredReceipt {
    pub dek_ref: String,
    pub shredded_at: DateTime<Utc>,
    /// Atestação do HSM (vazia no adaptador `LocalKeyStore` de laboratório).
    pub hsm_attestation: Vec<u8>,
}

pub trait KeyStore: Send + Sync {
    fn generate_dek(&self, titular_id: &str, finalidade: &str) -> Result<DekHandle, KeyStoreError>;
    fn encrypt(&self, dek_handle: &DekHandle, plaintext: &[u8]) -> Result<Vec<u8>, KeyStoreError>;
    fn decrypt(&self, dek_handle: &DekHandle, ciphertext: &[u8]) -> Result<Vec<u8>, KeyStoreError>;
    fn shred_dek(&self, dek_handle: &DekHandle) -> Result<ShredReceipt, KeyStoreError>;
}

/// Adaptador local em memória para testes e benchmarks (não substitui HSM em produção).
pub struct LocalKeyStore {
    keys: Mutex<HashMap<String, [u8; 32]>>,
    shredded: Mutex<HashMap<String, DateTime<Utc>>>,
}

impl Default for LocalKeyStore {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalKeyStore {
    pub fn new() -> Self {
        Self {
            keys: Mutex::new(HashMap::new()),
            shredded: Mutex::new(HashMap::new()),
        }
    }

    pub fn is_shredded(&self, dek_ref: &str) -> bool {
        self.shredded.lock().unwrap().contains_key(dek_ref)
    }
}

impl KeyStore for LocalKeyStore {
    fn generate_dek(&self, titular_id: &str, finalidade: &str) -> Result<DekHandle, KeyStoreError> {
        let dek_ref = format!("local://dek/{}", Uuid::new_v4());
        let mut key_bytes = [0u8; 32];
        getrandom::fill(&mut key_bytes).map_err(|_| KeyStoreError::RandomnessFailed)?;
        self.keys.lock().unwrap().insert(dek_ref.clone(), key_bytes);
        key_bytes.zeroize();

        Ok(DekHandle {
            dek_ref,
            titular_id: titular_id.to_string(),
            finalidade: finalidade.to_string(),
            created_at: Utc::now(),
        })
    }

    fn encrypt(&self, dek_handle: &DekHandle, plaintext: &[u8]) -> Result<Vec<u8>, KeyStoreError> {
        if self.is_shredded(&dek_handle.dek_ref) {
            return Err(KeyStoreError::AlreadyShredded);
        }
        let keys = self.keys.lock().unwrap();
        let key_bytes = keys
            .get(&dek_handle.dek_ref)
            .ok_or(KeyStoreError::KeyNotFound)?;

        let cipher =
            Aes256Gcm::new_from_slice(key_bytes).map_err(|_| KeyStoreError::EncryptionFailed)?;
        let mut nonce_bytes = [0u8; 12];
        getrandom::fill(&mut nonce_bytes).map_err(|_| KeyStoreError::RandomnessFailed)?;
        let nonce = Nonce::from(nonce_bytes);

        let ct = cipher
            .encrypt(&nonce, plaintext)
            .map_err(|_| KeyStoreError::EncryptionFailed)?;

        let mut out = Vec::with_capacity(12 + ct.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    fn decrypt(&self, dek_handle: &DekHandle, ciphertext: &[u8]) -> Result<Vec<u8>, KeyStoreError> {
        if self.is_shredded(&dek_handle.dek_ref) {
            return Err(KeyStoreError::AlreadyShredded);
        }
        if ciphertext.len() < 12 {
            return Err(KeyStoreError::InvalidCiphertext);
        }
        let keys = self.keys.lock().unwrap();
        let key_bytes = keys
            .get(&dek_handle.dek_ref)
            .ok_or(KeyStoreError::KeyNotFound)?;

        let cipher =
            Aes256Gcm::new_from_slice(key_bytes).map_err(|_| KeyStoreError::DecryptionFailed)?;
        let nonce_arr: [u8; 12] = ciphertext[..12]
            .try_into()
            .map_err(|_| KeyStoreError::InvalidCiphertext)?;
        let nonce = Nonce::from(nonce_arr);
        cipher
            .decrypt(&nonce, &ciphertext[12..])
            .map_err(|_| KeyStoreError::DecryptionFailed)
    }

    fn shred_dek(&self, dek_handle: &DekHandle) -> Result<ShredReceipt, KeyStoreError> {
        let mut keys = self.keys.lock().unwrap();
        if let Some(mut key_bytes) = keys.remove(&dek_handle.dek_ref) {
            key_bytes.zeroize();
            let shredded_at = Utc::now();
            self.shredded
                .lock()
                .unwrap()
                .insert(dek_handle.dek_ref.clone(), shredded_at);
            Ok(ShredReceipt {
                dek_ref: dek_handle.dek_ref.clone(),
                shredded_at,
                hsm_attestation: Vec::new(),
            })
        } else if self.shredded.lock().unwrap().contains_key(&dek_handle.dek_ref) {
            Err(KeyStoreError::AlreadyShredded)
        } else {
            Err(KeyStoreError::KeyNotFound)
        }
    }
}

/// Wrapper que vincula um `Afir` à sua `DEK`, payload PII cifrado e timestamp de *shredding*.
#[derive(Debug, Clone)]
pub struct AfirWithEncryption {
    pub afir: Afir,
    pub dek_handle: DekHandle,
    pub encrypted_pii: Vec<u8>,
    pub crypto_shred_timestamp: Option<DateTime<Utc>>,
}

impl AfirWithEncryption {
    pub fn encrypt_pii(
        mut afir: Afir,
        titular_id: &str,
        finalidade: &str,
        pii_bytes: &[u8],
        ks: &dyn KeyStore,
    ) -> Result<Self, KeyStoreError> {
        let dek_handle = ks.generate_dek(titular_id, finalidade)?;
        let encrypted_pii = ks.encrypt(&dek_handle, pii_bytes)?;
        afir.dek_ref = dek_handle.dek_ref.clone();
        Ok(Self {
            afir,
            dek_handle,
            encrypted_pii,
            crypto_shred_timestamp: None,
        })
    }

    pub fn shred(&mut self, ks: &dyn KeyStore) -> Result<ShredReceipt, KeyStoreError> {
        let receipt = ks.shred_dek(&self.dek_handle)?;
        self.crypto_shred_timestamp = Some(receipt.shredded_at);
        self.afir.crypto_shred_timestamp = Some(receipt.shredded_at.to_rfc3339());
        Ok(receipt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::sample_inference_afir;

    #[test]
    fn test_local_keystore_round_trip() {
        let ks = LocalKeyStore::new();
        let dek = ks.generate_dek("titular_001", "DEFESA_EXTERNA").unwrap();
        let plaintext = b"PII data: CPF 123.456.789-00";

        let ct = ks.encrypt(&dek, plaintext).unwrap();
        let pt = ks.decrypt(&dek, &ct).unwrap();
        assert_eq!(pt, plaintext);
    }

    #[test]
    fn test_crypto_shredding_makes_data_unrecoverable() {
        let ks = LocalKeyStore::new();
        let dek = ks.generate_dek("titular_001", "DEFESA_EXTERNA").unwrap();
        let ct = ks.encrypt(&dek, b"secret PII").unwrap();

        ks.shred_dek(&dek).unwrap();
        assert_eq!(ks.decrypt(&dek, &ct), Err(KeyStoreError::AlreadyShredded));
        assert_eq!(ks.shred_dek(&dek), Err(KeyStoreError::AlreadyShredded));
    }

    #[test]
    fn test_shred_receipt_and_afir_integration() {
        let ks = LocalKeyStore::new();
        let afir = sample_inference_afir();
        let mut wrapped = AfirWithEncryption::encrypt_pii(
            afir,
            "titular_001",
            "SEGURANCA_INTERNA",
            b"pii-payload",
            &ks,
        )
        .unwrap();
        assert_eq!(wrapped.afir.dek_ref, wrapped.dek_handle.dek_ref);
        assert!(wrapped.crypto_shred_timestamp.is_none());

        let before = Utc::now() - chrono::Duration::seconds(1);
        let receipt = wrapped.shred(&ks).unwrap();
        assert!(receipt.shredded_at > before);
        assert!(wrapped.crypto_shred_timestamp.is_some());
        assert!(wrapped.afir.crypto_shred_timestamp.is_some());
    }
}
