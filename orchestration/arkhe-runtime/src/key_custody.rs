//! Strict local file custody for Ed25519 signing keys.
//!
//! Security boundary:
//! - Never generates ephemeral random signing keys.
//! - Requires an operator-provisioned regular file containing a 32-byte (64 hex char) seed.
//! - Enforces owner-only `0600` permissions (`mode & 0o077 == 0`) on Unix and fails closed
//!   on missing, inaccessible, or permissive key files.

use arkhe_crypto::MlDsa65KeyPair;
use ed25519_dalek::SigningKey;
use std::path::Path;

/// Decode a 32-byte (64 hex character) Ed25519 seed.
pub fn decode_hex_32(hex_str: &str, label: &str) -> Result<[u8; 32], String> {
    let raw = hex::decode(hex_str.trim()).map_err(|e| format!("invalid hex for {label}: {e}"))?;
    raw.try_into()
        .map_err(|_| format!("{label} must be exactly 32 bytes (64 hex chars)"))
}

/// Lê um arquivo de chave local exigindo arquivo regular e permissão estrita `0600` no Unix.
fn read_strict_0600_key_file(path: &Path) -> Result<String, String> {
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("signing key {} inaccessible: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "signing key {} is not a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "signing key {} permissions {:o} are too permissive (must be 0600)",
                path.display(),
                mode
            ));
        }
    }
    std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read signing key {}: {e}", path.display()))
}

/// Load a 32-byte hex Ed25519 signing key from a local file with strict `0600`
/// owner-only permission verification on Unix. Fails closed on missing files,
/// non-regular files, or group/world-accessible modes.
pub fn load_signing_key_file(path: &Path, label: &str) -> Result<SigningKey, String> {
    let raw = read_strict_0600_key_file(path)?;
    let seed = decode_hex_32(&raw, label)?;
    Ok(SigningKey::from_bytes(&seed))
}

/// Carrega um par de chaves ML-DSA-65 (FIPS 204) codificado em hex (`pk || sk`) de um arquivo
/// local com verificação estrita de permissão `0600` no Unix (fail-closed).
pub fn load_mldsa65_keypair_file(path: &Path, label: &str) -> Result<MlDsa65KeyPair, String> {
    let raw = read_strict_0600_key_file(path)?;
    let bytes =
        hex::decode(raw.trim()).map_err(|e| format!("invalid hex for {label}: {e}"))?;
    MlDsa65KeyPair::from_bytes(&bytes)
        .map_err(|e| format!("invalid ML-DSA-65 keypair for {label}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_key_path(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "arkhe-key-custody-{}-{}-{}",
            name,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir.join("test.key.hex")
    }

    #[test]
    fn load_signing_key_file_rejects_missing_and_permissive_and_accepts_0600() {
        let missing = temp_key_path("missing");
        let err = load_signing_key_file(&missing, "test-key").unwrap_err();
        assert!(err.contains("inaccessible"), "unexpected error: {err}");

        let key_path = temp_key_path("perms");
        let seed_hex = hex::encode([0x42u8; 32]);
        fs::write(&key_path, &seed_hex).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
            let err = load_signing_key_file(&key_path, "test-key").unwrap_err();
            assert!(err.contains("too permissive"), "unexpected error: {err}");

            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let loaded = load_signing_key_file(&key_path, "test-key").expect("0600 key should load");
        assert_eq!(loaded.to_bytes(), [0x42u8; 32]);

        let _ = fs::remove_dir_all(key_path.parent().unwrap());
        let _ = fs::remove_dir_all(missing.parent().unwrap());
    }
}
