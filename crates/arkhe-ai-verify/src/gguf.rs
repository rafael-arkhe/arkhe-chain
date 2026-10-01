use arkhe_os_core::error::ArkheError;

pub fn verify_gguf_header(data: &[u8]) -> Result<(), ArkheError> {
    if data.len() >= 4 && &data[0..4] == b"GGUF" {
        Ok(())
    } else {
        Err(ArkheError::VerificationFailed("Invalid GGUF magic".into()))
    }
}
