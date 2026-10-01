use arkhe_os_core::error::ArkheError;

pub fn verify_safetensors_header(data: &[u8]) -> Result<(), ArkheError> {
    if data.len() < 8 {
        return Err(ArkheError::VerificationFailed("Header too small".into()));
    }
    let header_len = u64::from_le_bytes(data[0..8].try_into().unwrap());
    if header_len as usize + 8 > data.len() {
        return Err(ArkheError::VerificationFailed(
            "Header length exceeds data".into(),
        ));
    }
    Ok(())
}
