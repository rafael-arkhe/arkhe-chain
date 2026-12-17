//! Custódia estrita de arquivos locais para chaves de assinatura Ed25519 e ML-DSA-65.
//!
//! Fronteira de segurança (fail-closed):
//! - Nunca gera chaves efêmeras silenciosamente na inicialização.
//! - Exige arquivo regular provisionado pelo operador.
//! - Exige permissão exclusiva do proprietário `0600` (`mode & 0o077 == 0`) em sistemas Unix,
//!   falhando fechado diante de arquivos ausentes, inacessíveis ou com permissões excessivas.

use crate::{MlDsa65KeyPair, MLDSA65_PRIVATE_KEY_LEN, MLDSA65_PUBLIC_KEY_LEN};
use ed25519_dalek::SigningKey;
use std::path::Path;

/// Decodifica uma semente Ed25519 de 32 bytes (64 caracteres hexadecimais).
pub fn decode_hex_32(hex_str: &str, label: &str) -> Result<[u8; 32], String> {
    let raw = hex::decode(hex_str.trim())
        .map_err(|e| format!("hexadecimal inválido para {label}: {e}"))?;
    raw.try_into()
        .map_err(|_| format!("{label} deve ter exatamente 32 bytes (64 caracteres hexadecimais)"))
}

/// Verifica que `path` é um arquivo regular acessível e possui permissão `0600` em Unix.
pub fn verify_key_file_permissions(path: &Path, label: &str) -> Result<(), String> {
    let meta = std::fs::metadata(path).map_err(|e| {
        format!(
            "chave de assinatura {label} '{}' inacessível: {e}",
            path.display()
        )
    })?;
    if !meta.is_file() {
        return Err(format!(
            "chave de assinatura {label} '{}' não é um arquivo regular",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "permissões {:o} da chave {label} '{}' são permissivas demais (exigido 0600)",
                mode,
                path.display()
            ));
        }
    }
    Ok(())
}

/// Carrega uma chave de assinatura Ed25519 (semente hex de 32 bytes) de arquivo local `0600`.
pub fn load_ed25519_signing_key_file(path: &Path, label: &str) -> Result<SigningKey, String> {
    verify_key_file_permissions(path, label)?;
    let raw = std::fs::read_to_string(path).map_err(|e| {
        format!(
            "falha ao ler chave de assinatura {label} '{}': {e}",
            path.display()
        )
    })?;
    let seed = decode_hex_32(&raw, label)?;
    Ok(SigningKey::from_bytes(&seed))
}

/// Serializa um [`MlDsa65KeyPair`] como hexadecimal concatenado (`pk_bytes || sk_bytes`).
pub fn encode_mldsa65_keypair_hex(keypair: &MlDsa65KeyPair) -> String {
    let mut raw = Vec::with_capacity(MLDSA65_PUBLIC_KEY_LEN + MLDSA65_PRIVATE_KEY_LEN);
    raw.extend_from_slice(&keypair.public.key_bytes);
    raw.extend_from_slice(&keypair.private_key_bytes());
    hex::encode(raw)
}

/// Carrega um par de chaves ML-DSA-65 (FIPS 204) de arquivo local `0600` contendo
/// `pk_bytes || sk_bytes` em hexadecimal.
pub fn load_mldsa65_keypair_file(path: &Path, label: &str) -> Result<MlDsa65KeyPair, String> {
    verify_key_file_permissions(path, label)?;
    let raw = std::fs::read_to_string(path).map_err(|e| {
        format!(
            "falha ao ler par de chaves ML-DSA-65 {label} '{}': {e}",
            path.display()
        )
    })?;
    let bytes =
        hex::decode(raw.trim()).map_err(|e| format!("hexadecimal inválido para {label}: {e}"))?;
    let expected_len = MLDSA65_PUBLIC_KEY_LEN + MLDSA65_PRIVATE_KEY_LEN;
    if bytes.len() != expected_len {
        return Err(format!(
            "{label} deve ter exatamente {expected_len} bytes ({} caracteres hexadecimais), obtido {}",
            expected_len * 2,
            bytes.len()
        ));
    }
    let (pk_bytes, sk_bytes) = bytes.split_at(MLDSA65_PUBLIC_KEY_LEN);
    MlDsa65KeyPair::from_bytes(pk_bytes, sk_bytes)
        .map_err(|e| format!("material de chave ML-DSA-65 inválido para {label}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_key_path(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "arkhe-crypto-key-custody-{}-{}-{}",
            name,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir.join("key.hex")
    }

    #[test]
    fn ed25519_key_file_rejects_missing_and_permissive_and_loads_0600() {
        let missing = temp_key_path("ed-missing");
        let err = load_ed25519_signing_key_file(&missing, "ed-test").unwrap_err();
        assert!(err.contains("inacessível"), "erro inesperado: {err}");

        let key_path = temp_key_path("ed-perms");
        fs::write(&key_path, hex::encode([0x42u8; 32])).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
            let err = load_ed25519_signing_key_file(&key_path, "ed-test").unwrap_err();
            assert!(err.contains("permissivas"), "erro inesperado: {err}");
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let loaded =
            load_ed25519_signing_key_file(&key_path, "ed-test").expect("0600 deve carregar");
        assert_eq!(loaded.to_bytes(), [0x42u8; 32]);

        let _ = fs::remove_dir_all(key_path.parent().unwrap());
        let _ = fs::remove_dir_all(missing.parent().unwrap());
    }

    #[test]
    fn mldsa65_keypair_file_roundtrip_and_permission_enforcement() {
        let kp = MlDsa65KeyPair::generate();
        let encoded = encode_mldsa65_keypair_hex(&kp);
        let key_path = temp_key_path("pqc-perms");
        fs::write(&key_path, &encoded).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o640)).unwrap();
            let err = match load_mldsa65_keypair_file(&key_path, "pqc-test") {
                Err(err) => err,
                Ok(_) => panic!("arquivo 0640 deveria ser rejeitado"),
            };
            assert!(err.contains("permissivas"), "erro inesperado: {err}");
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let loaded = match load_mldsa65_keypair_file(&key_path, "pqc-test") {
            Ok(loaded) => loaded,
            Err(err) => panic!("0600 pqc deve carregar: {err}"),
        };
        assert_eq!(loaded.public, kp.public);
        let sig = loaded.sign(b"custody-roundtrip");
        assert!(kp.public.verify(b"custody-roundtrip", &sig));

        let _ = fs::remove_dir_all(key_path.parent().unwrap());
    }
}
