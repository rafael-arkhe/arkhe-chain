use arkhe_os_core::error::ArkheError;

pub fn verify_squashfs_header(bytes: &[u8]) -> Result<(), ArkheError> {
    if bytes.len() >= 4 && &bytes[0..4] == b"hsqs" {
        Ok(())
    } else {
        Err(ArkheError::ModuleError(
            "Invalid SquashFS magic header".into(),
        ))
    }
}
