//! Custódia estrita de arquivos locais para chaves de assinatura Ed25519 e ML-DSA-65.
//!
//! Fronteira de segurança (fail-closed):
//! - Nunca gera chaves efêmeras silenciosamente na inicialização.
//! - Abre o arquivo sem seguir links simbólicos (`O_NOFOLLOW` em Unix) e valida metadados sobre o
//!   descritor já aberto (`fstat`), eliminando janelas TOCTOU.
//! - Exige arquivo regular provisionado pelo operador com tamanho limitado a `64 KiB`.
//! - Exige permissão exclusiva do proprietário sem bits de execução, grupo ou outros
//!   (`mode & 0o177 == 0`, além de rejeitar setuid/setgid/sticky) em sistemas Unix,
//!   falhando fechado diante de arquivos ausentes, inacessíveis ou com permissões excessivas.
//! - Zeroiza buffers temporários de material de chave em memória com `zeroize::Zeroizing`.

use crate::{MlDsa65KeyPair, MLDSA65_PRIVATE_KEY_LEN, MLDSA65_PUBLIC_KEY_LEN};
use ed25519_dalek::SigningKey;
use std::fs::{File, Metadata, OpenOptions};
use std::io::Read;
use std::path::Path;
use zeroize::Zeroizing;

/// Teto rígido em bytes para arquivos locais de chave (64 KiB).
pub const MAX_KEY_FILE_BYTES: u64 = 64 * 1024;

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
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&raw);
    Ok(seed)
}

fn open_and_validate_key_file(path: &Path, label: &str) -> Result<(File, Metadata), String> {
    #[cfg(not(unix))]
    {
        let sym_meta = std::fs::symlink_metadata(path).map_err(|e| {
            format!(
                "chave de assinatura {label} '{}' inacessível: {e}",
                path.display()
            )
        })?;
        if sym_meta.file_type().is_symlink() {
            return Err(format!(
                "chave de assinatura {label} '{}' é um link simbólico (symlink) rejeitado",
                path.display()
            ));
        }
    }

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
                "chave de assinatura {label} '{}' é um link simbólico (symlink) rejeitado por O_NOFOLLOW",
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
        let mode = meta.permissions().mode() & 0o7777;
        if mode & 0o7177 != 0 {
            return Err(format!(
                "permissões {:04o} da chave {label} '{}' são permissivas demais (exigido 0600/0400, máscara 0o177)",
                mode,
                path.display()
            ));
        }
    }

    if meta.len() > MAX_KEY_FILE_BYTES {
        return Err(format!(
            "chave de assinatura {label} '{}' excede o teto máximo de {} bytes ({} bytes)",
            path.display(),
            MAX_KEY_FILE_BYTES,
            meta.len()
        ));
    }

    Ok((file, meta))
}

/// Verifica que `path` é um arquivo regular acessível (sem seguir symlinks),
/// respeita o teto de `64 KiB` e possui permissão restrita ao proprietário (`mode & 0o177 == 0`) em Unix.
pub fn verify_key_file_permissions(path: &Path, label: &str) -> Result<(), String> {
    open_and_validate_key_file(path, label).map(|_| ())
}

/// Abre, valida (`O_NOFOLLOW`, `0o177`, teto `64 KiB`) e lê um arquivo local de chave
/// diretamente do descritor validado, retornando o conteúdo em um buffer `Zeroizing<String>`.
pub fn read_key_file_strict(path: &Path, label: &str) -> Result<Zeroizing<String>, String> {
    let (file, meta) = open_and_validate_key_file(path, label)?;
    let cap = usize::try_from(meta.len().min(MAX_KEY_FILE_BYTES)).unwrap_or(0);
    let mut buf = Zeroizing::new(Vec::with_capacity(cap));

    file.take(MAX_KEY_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| {
            format!(
                "falha ao ler chave de assinatura {label} '{}': {e}",
                path.display()
            )
        })?;

    if buf.len() as u64 > MAX_KEY_FILE_BYTES {
        return Err(format!(
            "chave de assinatura {label} '{}' excede o teto máximo de {} bytes",
            path.display(),
            MAX_KEY_FILE_BYTES
        ));
    }

    match String::from_utf8(std::mem::take(&mut *buf)) {
        Ok(raw) => Ok(Zeroizing::new(raw)),
        Err(e) => {
            let utf8_err = e.utf8_error();
            let _invalid = Zeroizing::new(e.into_bytes());
            Err(format!(
                "chave de assinatura {label} '{}' não contém UTF-8 válido: {utf8_err}",
                path.display()
            ))
        }
    }
}

/// Carrega uma chave de assinatura Ed25519 (semente hex de 32 bytes) de arquivo local `0600`.
pub fn load_ed25519_signing_key_file(path: &Path, label: &str) -> Result<SigningKey, String> {
    let raw = read_key_file_strict(path, label)?;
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
    hex::encode(raw.as_slice())
}

/// Carrega um par de chaves ML-DSA-65 (FIPS 204) de arquivo local `0600` contendo
/// `pk_bytes || sk_bytes` em hexadecimal.
pub fn load_mldsa65_keypair_file(path: &Path, label: &str) -> Result<MlDsa65KeyPair, String> {
    let raw = read_key_file_strict(path, label)?;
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
        // 1. Symlink apontando para arquivo de chave válido 0600 deve ser rejeitado (O_NOFOLLOW).
        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt};

            let target_path = temp_key_path("symlink-target");
            fs::write(&target_path, hex::encode([0x24u8; 32])).unwrap();
            fs::set_permissions(&target_path, fs::Permissions::from_mode(0o600)).unwrap();

            let link_path = target_path.parent().unwrap().join("key.symlink");
            symlink(&target_path, &link_path).unwrap();

            let err = verify_key_file_permissions(&link_path, "symlink-test")
                .expect_err("symlink deveria ser rejeitado por verify_key_file_permissions");
            assert!(
                err.contains("symlink") || err.contains("O_NOFOLLOW"),
                "erro inesperado para symlink em verify_key_file_permissions: {err}"
            );

            let err = load_ed25519_signing_key_file(&link_path, "symlink-ed")
                .expect_err("symlink deveria ser rejeitado por load_ed25519_signing_key_file");
            assert!(
                err.contains("symlink") || err.contains("O_NOFOLLOW"),
                "erro inesperado para symlink em load_ed25519_signing_key_file: {err}"
            );

            let _ = fs::remove_dir_all(target_path.parent().unwrap());
        }

        // 2. Arquivo com bit de execução do proprietário (0700) deve ser rejeitado (máscara 0o177).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let exec_path = temp_key_path("exec-bit");
            fs::write(&exec_path, hex::encode([0x55u8; 32])).unwrap();
            fs::set_permissions(&exec_path, fs::Permissions::from_mode(0o700)).unwrap();

            let err = verify_key_file_permissions(&exec_path, "exec-test")
                .expect_err("arquivo 0700 deveria ser rejeitado");
            assert!(
                err.contains("permissivas"),
                "erro inesperado para arquivo 0700: {err}"
            );

            let err = load_ed25519_signing_key_file(&exec_path, "exec-ed")
                .expect_err("arquivo 0700 deveria ser rejeitado no carregamento");
            assert!(
                err.contains("permissivas"),
                "erro inesperado para arquivo 0700 no carregamento: {err}"
            );

            let _ = fs::remove_dir_all(exec_path.parent().unwrap());
        }

        // 3. Arquivo 0600 acima do teto de 64 KiB deve ser rejeitado antes da leitura irrestrita.
        let oversized_path = temp_key_path("oversized");
        let oversized_payload = vec![b'a'; 64 * 1024 + 2];
        fs::write(&oversized_path, &oversized_payload).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&oversized_path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let err = verify_key_file_permissions(&oversized_path, "oversized-perm")
            .expect_err("arquivo > 64 KiB deveria ser rejeitado por verify_key_file_permissions");
        assert!(
            err.contains("excede") || err.contains("teto"),
            "erro inesperado para arquivo > 64 KiB em verify_key_file_permissions: {err}"
        );

        let err = load_ed25519_signing_key_file(&oversized_path, "oversized-ed")
            .expect_err("arquivo > 64 KiB deveria ser rejeitado por load_ed25519_signing_key_file");
        assert!(
            err.contains("excede") || err.contains("teto"),
            "erro inesperado para arquivo > 64 KiB em load_ed25519_signing_key_file: {err}"
        );

        let err = match load_mldsa65_keypair_file(&oversized_path, "oversized-pqc") {
            Err(err) => err,
            Ok(_) => panic!("arquivo > 64 KiB deveria ser rejeitado por load_mldsa65_keypair_file"),
        };
        assert!(
            err.contains("excede") || err.contains("teto"),
            "erro inesperado para arquivo > 64 KiB em load_mldsa65_keypair_file: {err}"
        );

        let _ = fs::remove_dir_all(oversized_path.parent().unwrap());
    }
}
