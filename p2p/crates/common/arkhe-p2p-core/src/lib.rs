pub mod canonical;
pub mod job_protocol;
pub mod privacy_overlay;

use std::fs::OpenOptions;
use std::io::{self, Read};
use std::path::Path;

pub use arkhe_core::{
    from_canonical_cbor, hash_blake3, hash_domain, to_canonical_cbor, CoreCompatError as CoreError,
    Digest32,
};
pub use canonical::{from_strict_json_slice, CanonicalError};
pub use job_protocol::{
    AddressCheckEvidence, AddressChecker, CallToken, CallTokenSigner, HaltState, JobDescriptor,
    JobProtocolEngine, JobProtocolError, JobReceipt, JobReceiptVerifier, JobRecord, JobState,
    RevokedTokenRecord, StopConfirmation, WardenGate, WorkerTerminationProof,
    ARKHE_JOB_PROTOCOL_VERSION, CALL_TOKEN_SIGNING_DOMAIN, ERR_REVOKED_AT_USE,
    JOB_RECEIPT_SIGNING_DOMAIN, WORKER_TERMINATION_SIGNING_DOMAIN,
};
pub use privacy_overlay::{
    validate_daemon_hosting, FallbackPolicy, GatewayHealthStatus, GatewaySessionBinding,
    OverlayDaemonKind, OverlayGatewayHealthProbe, OverlayGatewayTarget, PrivacyAuditEventKind,
    PrivacyMode, PrivacyOverlayAuditEvent, PrivacyOverlayAuditSink, PrivacyOverlayEnforcer,
    PrivacyOverlayError, PrivacySessionRequest, RuntimeDomain, TorGatewayConfig,
    VerifiedPrivacySession, WireGuardGatewayConfig, PRIVACY_OVERLAY_AUDIT_DOMAIN,
    PRIVACY_OVERLAY_POLICY_VERSION, PRIVACY_SESSION_DIGEST_DOMAIN, STANDARD_IP_EXPOSURE_NOTICE,
    TOR_ONION_PRIVACY_NOTICE, TOR_OVER_WIREGUARD_PRIVACY_NOTICE, TOR_V3_ONION_LABEL_LEN,
    TOR_V3_ONION_SUFFIX, TOR_V3_VERSION_BYTE, WIREGUARD_PRIVACY_NOTICE,
};
pub use zeroize::Zeroizing;

/// Lê atomicamente um arquivo regular em `path` com limite rígido de `max_bytes`,
/// retornando o conteúdo em um buffer [`Zeroizing<Vec<u8>>`] (fail-closed).
///
/// # Contrato de Segurança (fail-closed)
/// - Em Unix, abre o arquivo **uma única vez** com `O_NOFOLLOW | O_NONBLOCK`, rejeitando
///   *symlinks* (válidos ou quebrados) com [`io::ErrorKind::InvalidInput`] e evitando bloqueio
///   indefinido em FIFOs ou dispositivos especiais.
/// - Inspeciona os metadados diretamente no descritor aberto (`fstat`), eliminando janelas
///   TOCTOU entre verificação e leitura:
///   - exige arquivo regular (`is_file()`), rejeitando diretórios, FIFOs, sockets e dispositivos
///     com [`io::ErrorKind::InvalidInput`];
///   - quando `require_mode_0600` é `true` em Unix, exige `mode & 0o077 == 0`, rejeitando
///     permissões permissivas com [`io::ErrorKind::PermissionDenied`];
///   - rejeita arquivos cujo tamanho reportado exceda `max_bytes` com [`io::ErrorKind::InvalidData`].
/// - Lê no máximo `max_bytes + 1` bytes via [`Read::take`], garantindo complexidade
///   `O(min(S, M))` em tempo e espaço e rejeitando com [`io::ErrorKind::InvalidData`] caso o
///   arquivo cresça acima de `max_bytes` durante a leitura.
pub fn read_regular_file_bounded(
    path: &Path,
    max_bytes: usize,
    require_mode_0600: bool,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut opts = OpenOptions::new();
    opts.read(true);

    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        opts.open(path).map_err(|err| {
            if err.raw_os_error() == Some(libc::ELOOP) {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "caminho '{}' não pode ser symlink (fail-closed)",
                        path.display()
                    ),
                )
            } else {
                err
            }
        })?
    };

    #[cfg(not(unix))]
    let file = {
        let sym_meta = std::fs::symlink_metadata(path)?;
        if sym_meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "caminho '{}' não pode ser symlink (fail-closed)",
                    path.display()
                ),
            ));
        }
        opts.open(path)?
    };

    let metadata = file.metadata()?;
    if !metadata.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "caminho '{}' deve ser um arquivo regular (fail-closed)",
                path.display()
            ),
        ));
    }

    #[cfg(unix)]
    if require_mode_0600 {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "permissões {:o} do arquivo '{}' são permissivas demais (exigido 0600)",
                    mode,
                    path.display()
                ),
            ));
        }
    }

    #[cfg(not(unix))]
    let _ = require_mode_0600;

    let file_len = metadata.len();
    if file_len > max_bytes as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "arquivo '{}' excede o limite máximo de {max_bytes} bytes",
                path.display()
            ),
        ));
    }

    let initial_cap = usize::try_from(file_len)
        .unwrap_or(max_bytes)
        .min(max_bytes)
        .saturating_add(1);
    let mut buf = Zeroizing::new(Vec::with_capacity(initial_cap));
    let limit = (max_bytes as u64).saturating_add(1);
    file.take(limit).read_to_end(&mut buf)?;

    if buf.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "arquivo '{}' excede o limite máximo de {max_bytes} bytes",
                path.display()
            ),
        ));
    }

    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_test_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "arkhe-p2p-core-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_digest_and_hashing() {
        let data = b"hello arkhe p2p";
        let d = hash_blake3(data);
        assert_ne!(d, Digest32::ZERO);
        let hex = d.to_hex();
        let parsed = Digest32::from_hex(&hex).unwrap();
        assert_eq!(d, parsed);
    }

    #[test]
    fn test_cbor_roundtrip() {
        let d = hash_blake3(b"test");
        let bytes = to_canonical_cbor(&d).unwrap();
        let back: Digest32 = from_canonical_cbor(&bytes).unwrap();
        assert_eq!(d, back);
    }

    #[test]
    fn test_read_regular_file_bounded_accepts_valid_and_rejects_oversized_and_dir() {
        let dir = unique_test_dir("bounded-basic");
        let ok_path = dir.join("ok.bin");
        std::fs::write(&ok_path, b"arkhe-ok").unwrap();

        let bytes = read_regular_file_bounded(&ok_path, 8, false).expect("leitura válida");
        assert_eq!(&*bytes, b"arkhe-ok");

        let oversized_err = read_regular_file_bounded(&ok_path, 7, false)
            .expect_err("arquivo acima do limite deve falhar fechado");
        assert_eq!(oversized_err.kind(), io::ErrorKind::InvalidData);

        let dir_err = read_regular_file_bounded(&dir, 1024, false)
            .expect_err("diretório não é arquivo regular e deve falhar fechado");
        assert_eq!(dir_err.kind(), io::ErrorKind::InvalidInput);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn test_read_regular_file_bounded_rejects_symlink_permissive_mode_and_fifo() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::{symlink, PermissionsExt};

        let dir = unique_test_dir("bounded-unix");
        let secret_path = dir.join("secret.key");
        std::fs::write(&secret_path, b"chave-privada").unwrap();

        // Permissão 0644 deve ser rejeitada quando require_mode_0600 == true.
        std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let perm_err = read_regular_file_bounded(&secret_path, 1024, true)
            .expect_err("modo 0644 deve ser rejeitado quando 0600 é exigido");
        assert_eq!(perm_err.kind(), io::ErrorKind::PermissionDenied);

        // Permissão 0600 deve ser aceita.
        std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let ok_secret =
            read_regular_file_bounded(&secret_path, 1024, true).expect("modo 0600 deve ser aceito");
        assert_eq!(&*ok_secret, b"chave-privada");

        // Symlink válido deve ser rejeitado via O_NOFOLLOW sem seguir o alvo.
        let sym_path = dir.join("secret-link.key");
        symlink(&secret_path, &sym_path).unwrap();
        let sym_err = read_regular_file_bounded(&sym_path, 1024, false)
            .expect_err("symlink válido deve ser rejeitado");
        assert_eq!(sym_err.kind(), io::ErrorKind::InvalidInput);

        // Symlink quebrado também deve ser rejeitado via O_NOFOLLOW.
        let dangling_path = dir.join("dangling.key");
        symlink(dir.join("inexistente.key"), &dangling_path).unwrap();
        let dangling_err = read_regular_file_bounded(&dangling_path, 1024, false)
            .expect_err("symlink quebrado deve ser rejeitado");
        assert_eq!(dangling_err.kind(), io::ErrorKind::InvalidInput);

        // FIFO não deve bloquear (O_NONBLOCK) e deve ser rejeitada por fstat (!is_file()).
        let fifo_path = dir.join("pipe.fifo");
        let c_fifo = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo deve criar FIFO de teste");
        let fifo_err = read_regular_file_bounded(&fifo_path, 1024, false)
            .expect_err("FIFO deve ser rejeitada sem bloquear");
        assert_eq!(fifo_err.kind(), io::ErrorKind::InvalidInput);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
