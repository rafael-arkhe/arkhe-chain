//! Custódia estrita de arquivos locais para chaves de assinatura Ed25519 e ML-DSA-65.
//!
//! Fronteira de segurança (fail-closed):
//! - Nunca gera chaves efêmeras silenciosamente na inicialização.
//! - Abre o arquivo em descritor único com `O_NOFOLLOW` em Unix (sem janela TOCTOU e sem seguir symlinks).
//! - Exige arquivo regular (`meta.is_file()`) provisionado pelo operador e tamanho limitado a `MAX_KEY_FILE_BYTES`.
//! - Exige permissão exclusiva do proprietário sem bits de execução (`mode & 0o177 == 0`) em sistemas Unix,
//!   falhando fechado diante de arquivos ausentes, inacessíveis ou com permissões excessivas.
//! - Zeroiza deterministicamente buffers intermediários de material secreto com `Zeroizing`.

use crate::{MlDsa65KeyPair, MLDSA65_PRIVATE_KEY_LEN, MLDSA65_PUBLIC_KEY_LEN};
use ed25519_dalek::SigningKey;
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::path::Path;
use zeroize::Zeroizing;

/// Limite máximo de bytes aceito na leitura de arquivos locais de material de chave (64 KiB).
pub const MAX_KEY_FILE_BYTES: usize = 64 * 1024;

/// Decodifica uma semente Ed25519 de 32 bytes (64 caracteres hexadecimais).
pub fn decode_hex_32(hex_str: &str, label: &str) -> Result<[u8; 32], String> {
    let raw = Zeroizing::new(
        hex::decode(hex_str.trim())
            .map_err(|e| format!("hexadecimal inválido para {label}: {e}"))?,
    );
    if raw.len() != 32 {
        return Err(format!(
            "{label} deve ter exatamente 32 bytes (64 caracteres hexadecimais)"
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn open_key_file_strict(path: &Path, label: &str) -> Result<File, String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }

    let file = opts.open(path).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return format!(
                "chave de assinatura {label} '{}' é um symlink não permitido (O_NOFOLLOW): {e}",
                path.display()
            );
        }
        format!(
            "chave de assinatura {label} '{}' inacessível: {e}",
            path.display()
        )
    })?;

    let meta = file.metadata().map_err(|e| {
        format!(
            "falha ao inspecionar metadados da chave {label} '{}': {e}",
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
        if (mode & 0o177) != 0 {
            return Err(format!(
                "permissões {:o} da chave {label} '{}' são permissivas demais (exigido 0600 sem bits de execução)",
                mode,
                path.display()
            ));
        }
    }
    Ok(file)
}

fn read_key_file_strict(
    path: &Path,
    label: &str,
    max_bytes: usize,
) -> Result<Zeroizing<String>, String> {
    let file = open_key_file_strict(path, label)?;
    let limit = (max_bytes as u64).saturating_add(1);
    let mut buf = Zeroizing::new(Vec::new());
    file.take(limit).read_to_end(&mut buf).map_err(|e| {
        format!(
            "falha ao ler chave de assinatura {label} '{}': {e}",
            path.display()
        )
    })?;
    if buf.len() > max_bytes {
        return Err(format!(
            "chave de assinatura {label} '{}' excede o limite máximo de {max_bytes} bytes",
            path.display()
        ));
    }
    let text = std::str::from_utf8(&buf).map_err(|e| {
        format!(
            "conteúdo UTF-8 inválido na chave de assinatura {label} '{}': {e}",
            path.display()
        )
    })?;
    Ok(Zeroizing::new(text.to_owned()))
}

/// Verifica que `path` é um arquivo regular acessível (sem seguir symlinks em Unix)
/// e possui permissão `0600` sem bits de execução (`mode & 0o177 == 0`) em Unix.
pub fn verify_key_file_permissions(path: &Path, label: &str) -> Result<(), String> {
    open_key_file_strict(path, label).map(|_| ())
}

/// Carrega uma chave de assinatura Ed25519 (semente hex de 32 bytes) de arquivo local `0600`.
pub fn load_ed25519_signing_key_file(path: &Path, label: &str) -> Result<SigningKey, String> {
    let raw = read_key_file_strict(path, label, MAX_KEY_FILE_BYTES)?;
    let seed = Zeroizing::new(decode_hex_32(&raw, label)?);
    Ok(SigningKey::from_bytes(&seed))
}

/// Serializa um [`MlDsa65KeyPair`] como hexadecimal concatenado (`pk_bytes || sk_bytes`).
pub fn encode_mldsa65_keypair_hex(keypair: &MlDsa65KeyPair) -> String {
    let mut raw = Zeroizing::new(Vec::with_capacity(
        MLDSA65_PUBLIC_KEY_LEN + MLDSA65_PRIVATE_KEY_LEN,
    ));
    raw.extend_from_slice(&keypair.public.key_bytes);
    raw.extend_from_slice(&keypair.private_key_bytes());
    hex::encode(&*raw)
}

/// Carrega um par de chaves ML-DSA-65 (FIPS 204) de arquivo local `0600` contendo
/// `pk_bytes || sk_bytes` em hexadecimal.
pub fn load_mldsa65_keypair_file(path: &Path, label: &str) -> Result<MlDsa65KeyPair, String> {
    let raw = read_key_file_strict(path, label, MAX_KEY_FILE_BYTES)?;
    let bytes = Zeroizing::new(
        hex::decode(raw.trim()).map_err(|e| format!("hexadecimal inválido para {label}: {e}"))?,
    );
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

    #[test]
    fn key_custody_rejects_symlink_exec_bits_and_oversized_file() {
        // 1. Arquivo acima de MAX_KEY_FILE_BYTES deve ser rejeitado fail-closed.
        let oversized_path = temp_key_path("oversized");
        let oversized_payload = "a".repeat(MAX_KEY_FILE_BYTES + 1);
        fs::write(&oversized_path, &oversized_payload).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&oversized_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let err_ed = load_ed25519_signing_key_file(&oversized_path, "ed-oversized").unwrap_err();
        assert!(
            err_ed.contains("limite") || err_ed.contains("excede"),
            "arquivo Ed25519 acima de MAX_KEY_FILE_BYTES deveria falhar por limite de tamanho, obtido: {err_ed}"
        );
        let err_pqc = match load_mldsa65_keypair_file(&oversized_path, "pqc-oversized") {
            Err(err) => err,
            Ok(_) => panic!("arquivo ML-DSA-65 acima de MAX_KEY_FILE_BYTES deveria ser rejeitado"),
        };
        assert!(
            err_pqc.contains("limite") || err_pqc.contains("excede"),
            "arquivo ML-DSA-65 acima de MAX_KEY_FILE_BYTES deveria falhar por limite de tamanho, obtido: {err_pqc}"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt};

            // 2. Bits de execução no proprietário (0o700) devem ser rejeitados (`mode & 0o177 != 0`).
            let exec_path = temp_key_path("exec-bits");
            fs::write(&exec_path, hex::encode([0x55u8; 32])).unwrap();
            fs::set_permissions(&exec_path, fs::Permissions::from_mode(0o700)).unwrap();
            let err_exec_verify = verify_key_file_permissions(&exec_path, "ed-exec").unwrap_err();
            assert!(
                err_exec_verify.contains("permissivas"),
                "arquivo 0700 deveria ser rejeitado em verify_key_file_permissions, obtido: {err_exec_verify}"
            );
            let err_exec_load = load_ed25519_signing_key_file(&exec_path, "ed-exec").unwrap_err();
            assert!(
                err_exec_load.contains("permissivas"),
                "arquivo 0700 deveria ser rejeitado em load_ed25519_signing_key_file, obtido: {err_exec_load}"
            );

            // 3. Symlink apontando para arquivo regular 0600 deve ser rejeitado (O_NOFOLLOW).
            let target_path = temp_key_path("symlink-target");
            fs::write(&target_path, hex::encode([0x66u8; 32])).unwrap();
            fs::set_permissions(&target_path, fs::Permissions::from_mode(0o600)).unwrap();
            let link_path = target_path.parent().unwrap().join("key-link.hex");
            symlink(&target_path, &link_path).unwrap();

            assert!(
                verify_key_file_permissions(&link_path, "ed-symlink").is_err(),
                "symlink deveria ser rejeitado por verify_key_file_permissions"
            );
            assert!(
                load_ed25519_signing_key_file(&link_path, "ed-symlink").is_err(),
                "symlink deveria ser rejeitado por load_ed25519_signing_key_file"
            );
            assert!(
                load_mldsa65_keypair_file(&link_path, "pqc-symlink").is_err(),
                "symlink deveria ser rejeitado por load_mldsa65_keypair_file"
            );

            let _ = fs::remove_dir_all(exec_path.parent().unwrap());
            let _ = fs::remove_dir_all(target_path.parent().unwrap());
        }

        let _ = fs::remove_dir_all(oversized_path.parent().unwrap());
    }
}
