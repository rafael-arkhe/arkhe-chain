use arkhe_core::Digest32;
use arkhe_crypto::{MlDsa65PublicKey, MlDsa65Signature};
use arkhe_mobile_mmr::{
    HardwareKeyProvider, KeyStoreError, LocalMmr, SealedCheckpoint, StrongBoxKeyStore,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Low-level Android KeyMint / StrongBox adapter invoked across the JNI boundary.
///
/// On Android devices, the Java/Kotlin `io.arkhe.mobile.KeyMintKeystoreAdapter` implements
/// these calls using `android.security.keystore.KeyGenParameterSpec.Builder.setIsStrongBoxBacked(true)`.
pub trait KeyMintAdapter: Send + Sync {
    /// Returns whether StrongBox (Titan M2) hardware key generation is available.
    fn is_strongbox_available(&self) -> bool;

    /// Generates non-exportable StrongBox ML-DSA-65 and TEE Ed25519 keys for `key_alias`
    /// with `attestation_challenge`, returning `(pqc_pubkey_bytes, ed25519_pubkey_bytes)`.
    fn generate_hardware_keys(
        &self,
        key_alias: &str,
        attestation_challenge: &[u8],
        require_strongbox: bool,
    ) -> Result<(Vec<u8>, [u8; 32]), KeyStoreError>;

    /// Signs `payload` inside StrongBox using the non-exportable ML-DSA-65 key.
    fn sign_strongbox_pqc(&self, key_alias: &str, payload: &[u8])
        -> Result<Vec<u8>, KeyStoreError>;

    /// Signs `payload` inside TEE using the non-exportable Ed25519 key.
    fn sign_tee_ed25519(&self, key_alias: &str, payload: &[u8]) -> Result<[u8; 64], KeyStoreError>;

    /// Collects the X.509 DER attestation certificate chain `[leaf, ..., root]` from Android KeyMint.
    fn get_attestation_certificate_chain(
        &self,
        key_alias: &str,
    ) -> Result<Vec<Vec<u8>>, KeyStoreError>;
}

/// [`HardwareKeyProvider`] backed by Android KeyMint/StrongBox via [`KeyMintAdapter`].
///
/// Never falls back silently to `OsRng`: if StrongBox is unavailable, key generation fails closed
/// with [`KeyStoreError::StrongBoxUnavailable`].
pub struct KeyMintKeyProvider {
    adapter: Arc<dyn KeyMintAdapter>,
    key_alias: String,
    pqc_pubkey: MlDsa65PublicKey,
    ed25519_pubkey: [u8; 32],
}

impl KeyMintKeyProvider {
    /// Initializes hardware keys in Android KeyMint/StrongBox.
    /// Fails closed with [`KeyStoreError::StrongBoxUnavailable`] if StrongBox is missing.
    pub fn initialize_strongbox(
        adapter: Arc<dyn KeyMintAdapter>,
        key_alias: impl Into<String>,
        attestation_challenge: &[u8],
    ) -> Result<Self, KeyStoreError> {
        if !adapter.is_strongbox_available() {
            return Err(KeyStoreError::StrongBoxUnavailable);
        }
        let key_alias = key_alias.into();
        let (pqc_bytes, ed_bytes) =
            adapter.generate_hardware_keys(&key_alias, attestation_challenge, true)?;
        Ok(Self {
            adapter,
            key_alias,
            pqc_pubkey: MlDsa65PublicKey {
                key_bytes: pqc_bytes,
            },
            ed25519_pubkey: ed_bytes,
        })
    }

    pub fn key_alias(&self) -> &str {
        &self.key_alias
    }
}

impl HardwareKeyProvider for KeyMintKeyProvider {
    fn strongbox_pqc_public_key(&self) -> Result<MlDsa65PublicKey, KeyStoreError> {
        Ok(self.pqc_pubkey.clone())
    }

    fn sign_strongbox_pqc(&self, message: &[u8]) -> Result<MlDsa65Signature, KeyStoreError> {
        let sig_bytes = self.adapter.sign_strongbox_pqc(&self.key_alias, message)?;
        Ok(MlDsa65Signature { sig_bytes })
    }

    fn tee_ed25519_public_key(&self) -> Result<[u8; 32], KeyStoreError> {
        Ok(self.ed25519_pubkey)
    }

    fn sign_tee_ed25519(&self, message: &[u8]) -> Result<[u8; 64], KeyStoreError> {
        self.adapter.sign_tee_ed25519(&self.key_alias, message)
    }

    fn attestation_certificate_chain_der(&self) -> Result<Vec<Vec<u8>>, KeyStoreError> {
        self.adapter
            .get_attestation_certificate_chain(&self.key_alias)
    }

    fn is_hardware_backed(&self) -> bool {
        true
    }
}

/// Limite máximo de bytes aceito pela fronteira JNI para o payload JSON de folhas (1 MiB).
pub const MAX_JNI_LEAVES_JSON_BYTES: usize = 1024 * 1024;

/// Limite máximo de folhas aceito pela fronteira JNI antes de construir o `LocalMmr`.
pub const MAX_JNI_LEAVES: usize = 16_384;

/// Output produced when sealing a checkpoint via Android KeyMint/StrongBox.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyMintSealedResult {
    pub sealed_checkpoint: SealedCheckpoint,
    pub x509_attestation_chain_der: Vec<Vec<u8>>,
    pub strongbox_pqc_pubkey: MlDsa65PublicKey,
    pub tee_ed25519_pubkey: [u8; 32],
}

/// Bridge functions for Android JNI integration
pub fn mobile_compute_bagged_peak(leaf_hashes_hex: &[String]) -> Result<String, String> {
    let mut mmr = LocalMmr::new();
    for h in leaf_hashes_hex {
        let digest = Digest32::from_hex(h).map_err(|e| e.to_string())?;
        mmr.append_leaf(digest);
    }
    Ok(mmr.compute_bagged_peak().to_hex())
}

/// Generates a serialized `AKG-MMR-v1` `MmrProof` JSON for `leaf_index`.
pub fn mobile_generate_proof(
    leaf_hashes_hex: &[String],
    leaf_index: usize,
) -> Result<String, String> {
    let mut mmr = LocalMmr::new();
    for h in leaf_hashes_hex {
        let digest = Digest32::from_hex(h).map_err(|e| e.to_string())?;
        mmr.append_leaf(digest);
    }
    let proof = mmr
        .generate_inclusion_proof(leaf_index)
        .map_err(|e| e.to_string())?;
    serde_json::to_string(&proof).map_err(|e| e.to_string())
}

/// Seals a `SealedCheckpoint` using a hardware-backed [`StrongBoxKeyStore`] (Android KeyMint)
/// and collects the device's X.509 attestation certificate chain.
pub fn mobile_seal_checkpoint_with_keymint(
    leaf_hashes_hex: &[String],
    checkpoint_seq: u64,
    sealed_at: u64,
    keystore: &StrongBoxKeyStore,
) -> Result<KeyMintSealedResult, String> {
    if !keystore.is_hardware_backed() {
        return Err(KeyStoreError::SoftwareFallbackForbidden.to_string());
    }
    let mut mmr = LocalMmr::new();
    for h in leaf_hashes_hex {
        let digest = Digest32::from_hex(h).map_err(|e| e.to_string())?;
        mmr.append_leaf(digest);
    }

    let provider = keystore.provider();
    let sealed_checkpoint =
        SealedCheckpoint::create_and_seal_with_provider(checkpoint_seq, &mmr, sealed_at, provider)
            .map_err(|e| e.to_string())?;
    let x509_attestation_chain_der = provider
        .attestation_certificate_chain_der()
        .map_err(|e| e.to_string())?;
    let strongbox_pqc_pubkey = provider
        .strongbox_pqc_public_key()
        .map_err(|e| e.to_string())?;
    let tee_ed25519_pubkey = provider
        .tee_ed25519_public_key()
        .map_err(|e| e.to_string())?;

    Ok(KeyMintSealedResult {
        sealed_checkpoint,
        x509_attestation_chain_der,
        strongbox_pqc_pubkey,
        tee_ed25519_pubkey,
    })
}

/// Valida limites e desserializa de forma estrita (AACA F0.1) o payload JSON de folhas da fronteira JNI.
pub fn parse_jni_leaves_json(raw: &str) -> Result<Vec<String>, String> {
    if raw.len() > MAX_JNI_LEAVES_JSON_BYTES {
        return Err(format!(
            "payload JSON de folhas excede o limite de {} bytes ({} bytes)",
            MAX_JNI_LEAVES_JSON_BYTES,
            raw.len()
        ));
    }
    let leaves: Vec<String> = arkhe_core::from_strict_json_slice(raw.as_bytes())
        .map_err(|e| format!("JSON de folhas inválido: {e}"))?;
    if leaves.len() > MAX_JNI_LEAVES {
        return Err(format!(
            "quantidade de folhas ({}) excede o limite máximo permitido ({})",
            leaves.len(),
            MAX_JNI_LEAVES
        ));
    }
    Ok(leaves)
}

/// Helper puro da fronteira JNI para computar o bagged peak do MMR a partir de JSON de folhas.
/// Falha de forma fechada retornando prefixo `ERR:` em qualquer erro de fronteira.
pub fn jni_compute_bagged_peak_str(raw: &str) -> String {
    match parse_jni_leaves_json(raw).and_then(|leaves| mobile_compute_bagged_peak(&leaves)) {
        Ok(peak) => peak,
        Err(e) => format!("ERR:{e}"),
    }
}

/// Helper puro da fronteira JNI para gerar a prova de inclusão MMR a partir de JSON de folhas e `leaf_index`.
/// Falha de forma fechada retornando prefixo `ERR:` em qualquer erro de fronteira.
pub fn jni_generate_proof_str(raw: &str, leaf_index: i64) -> String {
    let result = (|| -> Result<String, String> {
        let idx = usize::try_from(leaf_index)
            .map_err(|_| format!("leaf_index negativo ou inválido: {leaf_index}"))?;
        let leaves = parse_jni_leaves_json(raw)?;
        mobile_generate_proof(&leaves, idx)
    })();
    match result {
        Ok(proof_json) => proof_json,
        Err(e) => format!("ERR:{e}"),
    }
}

/// JNI entrypoint callable from Android Java/Kotlin (`io.arkhe.mobile.KeyMintBridge`):
/// computes the MMR bagged peak from a JSON array of hex leaf digests.
#[no_mangle]
pub extern "system" fn Java_io_arkhe_mobile_KeyMintBridge_nativeComputeBaggedPeak<'local>(
    mut env: jni::EnvUnowned<'local>,
    _class: jni::objects::JClass<'local>,
    leaves_json: jni::objects::JString<'local>,
) -> jni::sys::jstring {
    let res = env.with_env(|env| -> jni::errors::Result<jni::sys::jstring> {
        let raw = leaves_json.to_string();
        let out = jni_compute_bagged_peak_str(&raw);
        let jstr = jni::objects::JString::from_str(env, &out)?;
        Ok(jstr.into_raw())
    });
    match res.into_outcome() {
        jni::Outcome::Ok(ptr) => ptr,
        _ => std::ptr::null_mut(),
    }
}

/// JNI entrypoint callable from Android Java/Kotlin (`io.arkhe.mobile.KeyMintBridge`):
/// generates a serialized `MmrProof` JSON for `leaf_index`.
#[no_mangle]
pub extern "system" fn Java_io_arkhe_mobile_KeyMintBridge_nativeGenerateProof<'local>(
    mut env: jni::EnvUnowned<'local>,
    _class: jni::objects::JClass<'local>,
    leaves_json: jni::objects::JString<'local>,
    leaf_index: jni::sys::jlong,
) -> jni::sys::jstring {
    let res = env.with_env(|env| -> jni::errors::Result<jni::sys::jstring> {
        let raw = leaves_json.to_string();
        let out = jni_generate_proof_str(&raw, leaf_index);
        let jstr = jni::objects::JString::from_str(env, &out)?;
        Ok(jstr.into_raw())
    });
    match res.into_outcome() {
        jni::Outcome::Ok(ptr) => ptr,
        _ => std::ptr::null_mut(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_crypto::MlDsa65KeyPair;
    use arkhe_mobile_mmr::{CheckpointTrustRoot, MmrProof, PROFILE_ID};
    use arkhe_mobile_wer::{
        build_keymint_attestation_chain, TitanM2AttestationBinding, TitanM2Policy,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use std::collections::HashMap;
    use std::sync::Mutex;

    type SimulatedKeyEntry = (MlDsa65KeyPair, SigningKey, Vec<Vec<u8>>);

    struct SimulatedTitanM2Adapter {
        available: bool,
        keys: Mutex<HashMap<String, SimulatedKeyEntry>>,
        root_cert_der: Mutex<Option<Vec<u8>>>,
        verified_boot_key: Digest32,
    }

    impl SimulatedTitanM2Adapter {
        fn new(available: bool, verified_boot_key: Digest32) -> Self {
            Self {
                available,
                keys: Mutex::new(HashMap::new()),
                root_cert_der: Mutex::new(None),
                verified_boot_key,
            }
        }

        fn root_cert_der(&self) -> Vec<u8> {
            self.root_cert_der.lock().unwrap().clone().unwrap()
        }
    }

    impl KeyMintAdapter for SimulatedTitanM2Adapter {
        fn is_strongbox_available(&self) -> bool {
            self.available
        }

        fn generate_hardware_keys(
            &self,
            key_alias: &str,
            attestation_challenge: &[u8],
            require_strongbox: bool,
        ) -> Result<(Vec<u8>, [u8; 32]), KeyStoreError> {
            if require_strongbox && !self.available {
                return Err(KeyStoreError::StrongBoxUnavailable);
            }
            let pqc = MlDsa65KeyPair::generate();
            let mut rng = rand::rngs::OsRng;
            let ed = SigningKey::generate(&mut rng);
            let pqc_pub = pqc.public.key_bytes.clone();
            let ed_pub = ed.verifying_key().to_bytes();

            let (chain_blob, root_der) = build_keymint_attestation_chain(
                &[0x42, 0x01],
                attestation_challenge,
                self.verified_boot_key.as_bytes(),
                true,
                0,
            );
            let chain = vec![chain_blob];
            *self.root_cert_der.lock().unwrap() = Some(root_der);
            self.keys
                .lock()
                .unwrap()
                .insert(key_alias.to_string(), (pqc, ed, chain));
            Ok((pqc_pub, ed_pub))
        }

        fn sign_strongbox_pqc(
            &self,
            key_alias: &str,
            payload: &[u8],
        ) -> Result<Vec<u8>, KeyStoreError> {
            let guard = self.keys.lock().unwrap();
            let (pqc, _, _) = guard
                .get(key_alias)
                .ok_or_else(|| KeyStoreError::SigningFailed {
                    reason: "alias não encontrado no KeyMint".into(),
                })?;
            Ok(pqc.sign(payload).sig_bytes)
        }

        fn sign_tee_ed25519(
            &self,
            key_alias: &str,
            payload: &[u8],
        ) -> Result<[u8; 64], KeyStoreError> {
            let guard = self.keys.lock().unwrap();
            let (_, ed, _) = guard
                .get(key_alias)
                .ok_or_else(|| KeyStoreError::SigningFailed {
                    reason: "alias não encontrado no TEE".into(),
                })?;
            Ok(ed.sign(payload).to_bytes())
        }

        fn get_attestation_certificate_chain(
            &self,
            key_alias: &str,
        ) -> Result<Vec<Vec<u8>>, KeyStoreError> {
            let guard = self.keys.lock().unwrap();
            let (_, _, chain) = guard
                .get(key_alias)
                .ok_or(KeyStoreError::AttestationUnavailable)?;
            Ok(chain.clone())
        }
    }

    #[test]
    fn test_jni_bridge_peak() {
        let leaves = vec![
            arkhe_core::hash_blake3(b"1").to_hex(),
            arkhe_core::hash_blake3(b"2").to_hex(),
        ];
        let peak = mobile_compute_bagged_peak(&leaves).unwrap();
        assert!(!peak.is_empty());

        let proof_json = mobile_generate_proof(&leaves, 0).unwrap();
        let proof: MmrProof = serde_json::from_str(&proof_json).unwrap();
        assert_eq!(proof.profile, PROFILE_ID);
        assert_eq!(proof.bagged_peak_hash.to_hex(), peak);
        assert!(LocalMmr::verify_inclusion(
            &arkhe_core::hash_blake3(b"1"),
            &proof
        ));
    }

    #[test]
    fn test_keymint_jni_bridge_seals_checkpoint_and_verifies_x509_chain() {
        let vbk = arkhe_core::hash_blake3(b"titan-m2-vbk");
        let adapter = Arc::new(SimulatedTitanM2Adapter::new(true, vbk));

        let provider = KeyMintKeyProvider::initialize_strongbox(
            adapter.clone(),
            "arkhe_strongbox_v1",
            b"challenge-nonce-99",
        )
        .expect("StrongBox key generation must succeed");
        let keystore = StrongBoxKeyStore::from_hardware_provider(provider)
            .expect("hardware-backed keystore must initialize");

        let leaves = vec![
            arkhe_core::hash_blake3(b"wer-1").to_hex(),
            arkhe_core::hash_blake3(b"wer-2").to_hex(),
        ];
        let sealed = mobile_seal_checkpoint_with_keymint(&leaves, 1, 1_770_000_000, &keystore)
            .expect("checkpoint sealing via KeyMint must succeed");

        // Verify SealedCheckpoint against pinned hardware public keys
        let trust_root = CheckpointTrustRoot {
            trusted_strongbox_pqc_keys: vec![sealed.strongbox_pqc_pubkey.clone()],
            trusted_tee_ed25519_keys: vec![sealed.tee_ed25519_pubkey],
        };
        assert!(sealed.sealed_checkpoint.verify(&trust_root).is_ok());

        // Verify X.509 attestation certificate chain via TitanM2AttestationBinding
        let mut policy = TitanM2Policy::strict(vec![adapter.root_cert_der()]);
        policy.expected_challenge = Some(b"challenge-nonce-99".to_vec());
        let attestation_blob: Vec<u8> = sealed.x509_attestation_chain_der.concat();
        let app_meas = arkhe_core::hash_blake3(b"arkhe.mobile.keymint");
        let expected_hash = TitanM2AttestationBinding::compute_device_attestation_hash(
            &attestation_blob,
            1,
            &app_meas,
        );
        let verified = TitanM2AttestationBinding::verify_binding_detailed(
            &expected_hash,
            &attestation_blob,
            1,
            &app_meas,
            &policy,
        )
        .expect("X.509 attestation chain from KeyMint must verify");
        assert_eq!(verified.attestation_challenge, b"challenge-nonce-99");
        assert_eq!(verified.verified_boot_key, vbk.as_bytes());
    }

    #[test]
    fn test_keymint_fails_closed_when_strongbox_unavailable_no_osrng_fallback() {
        let vbk = arkhe_core::hash_blake3(b"titan-m2-vbk");
        let unavailable_adapter = Arc::new(SimulatedTitanM2Adapter::new(false, vbk));

        let res = KeyMintKeyProvider::initialize_strongbox(
            unavailable_adapter,
            "arkhe_strongbox_v1",
            b"challenge",
        );
        assert!(matches!(res, Err(KeyStoreError::StrongBoxUnavailable)));

        // Software keystore must be rejected by production hardware-only sealing API
        let sw_keystore = StrongBoxKeyStore::init_keystore();
        let leaves = vec![arkhe_core::hash_blake3(b"wer-1").to_hex()];
        assert!(
            mobile_seal_checkpoint_with_keymint(&leaves, 1, 1_770_000_000, &sw_keystore).is_err()
        );
    }

    #[test]
    fn test_jni_bridge_fails_closed_on_malformed_or_oversized_leaves_json() {
        let empty_mmr_peak = mobile_compute_bagged_peak(&[]).unwrap();

        // 1. JSON corrompido deve falhar fechado com prefixo ERR: (nunca o digest de MMR vazio)
        let malformed_peak = jni_compute_bagged_peak_str("{corrompido");
        assert!(
            malformed_peak.starts_with("ERR:"),
            "JSON corrompido deve retornar ERR:, obtido: {malformed_peak}"
        );
        assert_ne!(malformed_peak, empty_mmr_peak);

        let malformed_proof = jni_generate_proof_str("{corrompido", 0);
        assert!(
            malformed_proof.starts_with("ERR:"),
            "JSON corrompido em nativeGenerateProof deve retornar ERR:, obtido: {malformed_proof}"
        );

        // 2. JSON com dados residuais (trailing data) ou tipo incorreto deve falhar fechado
        let trailing_peak = jni_compute_bagged_peak_str("[] trailing");
        assert!(
            trailing_peak.starts_with("ERR:"),
            "JSON com trailing data deve retornar ERR:, obtido: {trailing_peak}"
        );
        let wrong_type_peak = jni_compute_bagged_peak_str(r#"{"leaf":"abc"}"#);
        assert!(
            wrong_type_peak.starts_with("ERR:"),
            "JSON que não é array de strings deve retornar ERR:, obtido: {wrong_type_peak}"
        );

        // 3. Payload acima de MAX_JNI_LEAVES_JSON_BYTES deve falhar fechado
        let oversized_bytes = format!("[{}]", " ".repeat(MAX_JNI_LEAVES_JSON_BYTES));
        assert!(oversized_bytes.len() > MAX_JNI_LEAVES_JSON_BYTES);
        let oversized_peak = jni_compute_bagged_peak_str(&oversized_bytes);
        assert!(
            oversized_peak.starts_with("ERR:"),
            "payload acima de MAX_JNI_LEAVES_JSON_BYTES deve retornar ERR:, obtido: {oversized_peak}"
        );
        let oversized_proof = jni_generate_proof_str(&oversized_bytes, 0);
        assert!(
            oversized_proof.starts_with("ERR:"),
            "payload acima de MAX_JNI_LEAVES_JSON_BYTES em prova deve retornar ERR:, obtido: {oversized_proof}"
        );

        // 4. Quantidade de folhas acima de MAX_JNI_LEAVES deve falhar fechado
        let too_many_leaves = vec![String::new(); MAX_JNI_LEAVES + 1];
        let too_many_leaves_json = serde_json::to_string(&too_many_leaves).unwrap();
        assert!(too_many_leaves_json.len() <= MAX_JNI_LEAVES_JSON_BYTES);
        let too_many_peak = jni_compute_bagged_peak_str(&too_many_leaves_json);
        assert!(
            too_many_peak.starts_with("ERR:"),
            "quantidade acima de MAX_JNI_LEAVES deve retornar ERR:, obtido: {too_many_peak}"
        );

        // 5. leaf_index negativo deve falhar fechado mesmo com JSON válido
        let valid_leaves = vec![
            arkhe_core::hash_blake3(b"jni-leaf-0").to_hex(),
            arkhe_core::hash_blake3(b"jni-leaf-1").to_hex(),
        ];
        let valid_leaves_json = serde_json::to_string(&valid_leaves).unwrap();
        let neg_index_proof = jni_generate_proof_str(&valid_leaves_json, -1);
        assert!(
            neg_index_proof.starts_with("ERR:"),
            "leaf_index = -1 deve retornar ERR:, obtido: {neg_index_proof}"
        );

        // 6. Caminho feliz via helpers puros JNI
        let ok_peak = jni_compute_bagged_peak_str(&valid_leaves_json);
        assert!(!ok_peak.starts_with("ERR:"));
        assert_eq!(ok_peak, mobile_compute_bagged_peak(&valid_leaves).unwrap());

        let ok_proof_json = jni_generate_proof_str(&valid_leaves_json, 1);
        assert!(!ok_proof_json.starts_with("ERR:"));
        let proof: MmrProof = arkhe_core::from_strict_json_slice(ok_proof_json.as_bytes()).unwrap();
        assert_eq!(proof.bagged_peak_hash.to_hex(), ok_peak);
    }

    #[test]
    fn test_keymint_sealed_result_denies_unknown_fields() {
        let vbk = arkhe_core::hash_blake3(b"titan-m2-vbk-strict");
        let adapter = Arc::new(SimulatedTitanM2Adapter::new(true, vbk));
        let provider = KeyMintKeyProvider::initialize_strongbox(
            adapter,
            "arkhe_strongbox_strict",
            b"strict-challenge",
        )
        .expect("geração StrongBox deve ter sucesso");
        let keystore = StrongBoxKeyStore::from_hardware_provider(provider)
            .expect("keystore de hardware deve inicializar");

        let leaves = vec![arkhe_core::hash_blake3(b"wer-strict").to_hex()];
        let sealed = mobile_seal_checkpoint_with_keymint(&leaves, 1, 1_770_000_000, &keystore)
            .expect("selamento KeyMint deve ter sucesso");

        let valid_json = serde_json::to_string(&sealed).unwrap();
        let roundtrip: KeyMintSealedResult =
            arkhe_core::from_strict_json_slice(valid_json.as_bytes())
                .expect("KeyMintSealedResult válido deve desserializar em modo estrito");
        assert_eq!(roundtrip, sealed);

        let trimmed = valid_json.trim_end();
        assert!(trimmed.ends_with('}'));

        // Campo extra desconhecido deve ser rejeitado por #[serde(deny_unknown_fields)]
        let with_unknown = format!(
            "{},\"unexpected_jni_field\":true}}",
            &trimmed[..trimmed.len() - 1]
        );
        let err =
            arkhe_core::from_strict_json_slice::<KeyMintSealedResult>(with_unknown.as_bytes())
                .expect_err("KeyMintSealedResult deve rejeitar campos desconhecidos");
        assert!(
            err.to_string().contains("unknown field"),
            "erro esperado de campo desconhecido: {err}"
        );

        // Chave JSON duplicada deve ser rejeitada pelo parser estrito
        let with_dup = format!(
            "{},\"x509_attestation_chain_der\":[]}}",
            &trimmed[..trimmed.len() - 1]
        );
        let dup_err =
            arkhe_core::from_strict_json_slice::<KeyMintSealedResult>(with_dup.as_bytes())
                .expect_err("KeyMintSealedResult deve rejeitar chaves JSON duplicadas");
        assert!(
            dup_err.to_string().contains("chave JSON duplicada"),
            "erro esperado de chave duplicada: {dup_err}"
        );
    }
}
